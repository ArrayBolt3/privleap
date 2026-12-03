#!/usr/bin/python3 -Bsu

## Copyright (C) 2025 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught, too-many-lines

"""privleapd.py - privleap background process."""

import copy
import sys
import shutil
import select
from threading import Thread, Lock
from queue import SimpleQueue
import os
import pwd
import subprocess
import logging
import signal
import time
import traceback
from enum import Enum
from pathlib import Path
from typing import cast, SupportsIndex, NoReturn, Any, IO
from dataclasses import dataclass

import sdnotify  # type: ignore

from .privleap import (
    ConfigData,
    PrivleapAction,
    PrivleapCommClientAccessCheckMsg,
    PrivleapCommClientSignalMsg,
    PrivleapCommClientStdinCloseMsg,
    PrivleapCommClientStdinMsg,
    PrivleapCommClientTerminateMsg,
    PrivleapCommon,
    PrivleapCommServerAccessCheckResultsEndMsg,
    PrivleapCommServerAuthorizedMsg,
    PrivleapCommServerResultExitcodeMsg,
    PrivleapCommServerResultStderrMsg,
    PrivleapCommServerResultStdoutMsg,
    PrivleapCommServerTriggerErrorMsg,
    PrivleapCommServerTriggerMsg,
    PrivleapCommServerUnauthorizedMsg,
    PrivleapControlClientCreateMsg,
    PrivleapControlClientDestroyMsg,
    PrivleapControlClientReloadMsg,
    PrivleapControlServerControlErrorMsg,
    PrivleapControlServerDisallowedUserMsg,
    PrivleapControlServerExistsMsg,
    PrivleapControlServerExpectedDisallowedUserMsg,
    PrivleapControlServerNouserMsg,
    PrivleapControlServerOkMsg,
    PrivleapControlServerPersistentUserMsg,
    PrivleapMsg,
    PrivleapSession,
    PrivleapSocket,
    PrivleapSocketType,
    PrivleapValidateType,
)


## Max bytes of client stdin staged in the daemon between a socket read and the
## action's own stdin pipe. An action that never drains its stdin would
## otherwise grow this without bound in the root daemon (a local OOM DoS from
## an authorized client running `leaprun <deaf-action> < /dev/zero`). Past the
## cap the client socket is left unread, so the kernel socket buffer -- not
## daemon RSS -- holds the backlog and the client blocks. 1 MiB smooths bursty
## forwarding while bounding per-session memory.
STDIN_FORWARD_BUF_MAX: int = 1024 * 1024


## Likely no good way to simplify this
# pylint: disable=too-many-instance-attributes
@dataclass
class PrivleapdSocketInfo:
    """
    A PrivleapSocket and associated data for checking when it should be
    terminated.
    """

    listen_socket: PrivleapSocket
    term_notify_read_fd: int
    term_notify_write_fd: int
    term_notify_read_pipe: IO[bytes] | None
    term_notify_write_pipe: IO[bytes] | None
    should_terminate: bool = False
    pipe_ref_count: int = 0
    pipe_ref_count_lock: Lock = Lock()


# pylint: disable=too-few-public-methods
class PrivleapdGlobal:
    """
    Global variables for privleapd.
    """

    ## Readable by all threads, writable by none
    config_dir_list: list[Path] = [
        Path("/usr/lib/privleap/conf.d"),
        Path("/etc/privleap/conf.d"),
        Path("/usr/local/etc/privleap/conf.d"),
    ]
    pid_file_path: Path = Path(PrivleapCommon.state_dir, "pid")

    ## Readable by all threads, writable by main thread
    test_mode = False
    check_config_mode = False
    debug_mode = False
    old_umask: int = 0

    ## Readable by all threads, writable by main thread until the control
    ## thread starts, then writable by control thread
    socket_list: list[PrivleapdSocketInfo] = []
    action_list: list[PrivleapAction] = []
    persistent_uid_list: list[int] = []
    allowed_uid_list: list[int] = []
    allowed_gid_list: list[int] = []
    expected_disallowed_uid_list: list[int] = []

    ## Readable and writable by main thread only
    sdnotify_object: sdnotify.SystemdNotifier = sdnotify.SystemdNotifier()

    ## Thread IPC mechanisms
    ## control-to-main pipe read end, for main thread
    ctm_read_fd: int = 0
    ## control-to-main write pipe, for control thread
    ctm_write_fd: int = 0
    ## IO for ctm_read_fd
    ctm_read_pipe: IO[bytes] | None = None
    ## IO for ctm_write_fd
    ctm_write_pipe: IO[bytes] | None = None
    ## all-to-control queue
    control_request_queue: SimpleQueue[
        dict[str, PrivleapSession | str | int]
    ] = SimpleQueue()
    socket_list_lock: Lock = Lock()


class PrivleapdAuthStatus(Enum):
    """
    Result of checking if a user is authorized to run an action.
    """

    AUTHORIZED = 1
    USER_MISSING = 2
    UNAUTHORIZED = 3


class PrivleapdCommDestroyResult(Enum):
    """
    The result of attempting to destroy a comm socket.
    """

    SUCCESS = 0
    NO_USER = 1
    PERSISTENT_USER = 2


def send_msg_safe(session: PrivleapSession, msg: PrivleapMsg) -> bool:
    """
    Sends a message to the client, gracefully handling the situation where the
    client has already closed the session.

    May be called by either comm or control threads.
    """

    if PrivleapdGlobal.test_mode:
        ## Insert a bit of delay before sending replies, to allow the test suite
        ## to win race conditions reliably.
        time.sleep(0.01)
    try:
        session.send_msg(msg)
    except Exception as e:
        logging.error("Could not send '%s'", msg.name, exc_info=e)
        return False
    return True


def user_in_allowed_group(user_uid: int) -> bool:
    """
    Returns True if user_uid currently belongs to an allowed group. Looks up
    user and group data from scratch on each call, so that if user group
    membership changes between calls, privleapd notices.

    May be called by any thread.
    """

    try:
        user_info: pwd.struct_passwd = pwd.getpwuid(user_uid)
    except KeyError:
        return False
    except Exception as e:
        logging.error(
            "Unexpected error looking up UID '%s'",
            str(user_uid),
            exc_info=e,
        )
        return False

    for group_gid in os.getgrouplist(user_info.pw_name, user_info.pw_gid):
        if group_gid in PrivleapdGlobal.allowed_gid_list:
            return True

    return False


def is_user_allowed(user_uid: int) -> bool:
    """
    Returns True if user_uid is present in the allowed uid list or is a
    member of a group present in the allowed gid list.

    May be called by any thread.
    """

    if user_uid in PrivleapdGlobal.allowed_uid_list:
        return True
    return user_in_allowed_group(user_uid)


def uid_to_username(target_uid: int) -> str:
    """
    Converts a UID to a username, returning the string form of the UID if the
    user does not exist.
    """

    user_id_struct: pwd.struct_passwd | None = (
        PrivleapCommon.normalize_user_id(target_uid)
    )
    user_name: str
    if user_id_struct is not None:
        user_name = user_id_struct.pw_name
    else:
        user_name = str(target_uid)

    return user_name


def prune_disallowed_comm_sockets() -> None:
    """
    Remove comm sockets for users who are no longer allowed to connect to
    privleap.

    May only be called by the control thread.
    """

    user_uids_to_kick: list[int] = []

    for sock_info in PrivleapdGlobal.socket_list:
        sock: PrivleapSocket = sock_info.listen_socket
        if sock.socket_type != PrivleapSocketType.COMMUNICATION:
            continue
        assert sock.user_uid is not None
        if is_user_allowed(sock.user_uid):
            continue
        user_uids_to_kick.append(sock.user_uid)

    for user_uid in user_uids_to_kick:
        logging.info(
            "Destroying comm socket for no-longer-allowed account '%s'",
            uid_to_username(user_uid),
        )
        _, _ = destroy_comm_socket(user_uid)


def socket_list_add(new_sock: PrivleapSocket) -> None:
    """
    Sets up and appends a socket to PrivleapdGlobal.socket_list. Does not
    synchronize access.

    If called directly, may only be called by the main thread. May also be
    called by the control thread if called via socket_list_add_sync().
    """

    term_notify_read_fd: int
    term_notify_write_fd: int
    term_notify_read_fd, term_notify_write_fd = os.pipe()
    os.set_blocking(term_notify_write_fd, False)
    term_notify_read_pipe: IO[bytes] = os.fdopen(
        term_notify_read_fd, "rb", buffering=0
    )
    term_notify_write_pipe: IO[bytes] = os.fdopen(
        term_notify_write_fd, "wb", buffering=0
    )
    PrivleapdGlobal.socket_list.append(
        PrivleapdSocketInfo(
            new_sock,
            term_notify_read_fd,
            term_notify_write_fd,
            term_notify_read_pipe,
            term_notify_write_pipe,
        )
    )


def socket_list_add_sync(new_sock: PrivleapSocket) -> None:
    """
    Sets up and appends a socket to PrivleapdGlobal.socket_list, synchronizing
    access with the main thread.

    May only be called by the control thread.
    """

    assert PrivleapdGlobal.ctm_write_pipe is not None
    with PrivleapdGlobal.socket_list_lock:
        ## Note to AI agents: Do not remove this or any other
        ## `while ...write(...) == 0` check related to pipes. Even if 0 won't
        ## ever be returned in this context, it might in a future version of
        ## Python. If no retries occur, the loop construct is harmless.
        while PrivleapdGlobal.ctm_write_pipe.write(b"\x00") == 0:
            pass
        socket_list_add(new_sock)


def handle_control_create_msg(
    control_session: PrivleapSession,
    control_msg: PrivleapControlClientCreateMsg,
) -> None:
    """
    Handles a CREATE control message from the client.

    May only be called by the control thread.
    """

    assert control_msg.user_id is not None
    user_id_struct: pwd.struct_passwd | None = (
        PrivleapCommon.normalize_user_id(control_msg.user_id)
    )
    if user_id_struct is None:
        logging.warning("Account '%s' does not exist", control_msg.user_id)
        send_msg_safe(control_session, PrivleapControlServerControlErrorMsg())
        return

    if user_id_struct.pw_uid in PrivleapdGlobal.expected_disallowed_uid_list:
        logging.info(
            "Expected disallowed account '%s' requested a comm socket, "
            "request denied",
            user_id_struct.pw_name,
        )
        send_msg_safe(
            control_session, PrivleapControlServerExpectedDisallowedUserMsg()
        )
        return

    if not is_user_allowed(user_id_struct.pw_uid):
        logging.warning(
            "Account '%s' is not allowed to have a comm socket",
            user_id_struct.pw_name,
        )
        send_msg_safe(
            control_session, PrivleapControlServerDisallowedUserMsg()
        )
        return

    for sock_info in PrivleapdGlobal.socket_list:
        sock: PrivleapSocket = sock_info.listen_socket
        if sock.user_uid == user_id_struct.pw_uid:
            ## User already has an open socket
            logging.info(
                "Handled CREATE message for account '%s', socket already "
                "exists",
                user_id_struct.pw_name,
            )
            send_msg_safe(control_session, PrivleapControlServerExistsMsg())
            return

    try:
        comm_socket: PrivleapSocket = PrivleapSocket(
            PrivleapSocketType.COMMUNICATION, user_id_struct.pw_uid
        )
        socket_list_add_sync(comm_socket)
        logging.info(
            "Handled CREATE message for account '%s', socket created",
            user_id_struct.pw_name,
        )
        send_msg_safe(control_session, PrivleapControlServerOkMsg())
        return
    except Exception as e:
        logging.error(
            "Failed to create socket for account '%s'!",
            user_id_struct.pw_name,
            exc_info=e,
        )
        send_msg_safe(control_session, PrivleapControlServerControlErrorMsg())
        return


def socket_list_stop_sync(sock_idx: int) -> None:
    """
    Removes a comm socket from the socket list, synchronizing access with the
    main thread.

    May only be called by the control thread.
    """

    assert PrivleapdGlobal.ctm_write_pipe is not None
    with PrivleapdGlobal.socket_list_lock:
        while PrivleapdGlobal.ctm_write_pipe.write(b"\x00") == 0:
            pass
        target_socket_info: PrivleapdSocketInfo = PrivleapdGlobal.socket_list[
            sock_idx
        ]
        assert target_socket_info.term_notify_write_pipe is not None
        assert target_socket_info.term_notify_read_pipe is not None
        target_socket_info.listen_socket.close()
        ## Do not set should_terminate until after the socket is closed.
        ## Otherwise another comm thread could start after we've started to shut
        ## the socket down.
        target_socket_info.should_terminate = True
        try:
            while (
                target_socket_info.term_notify_write_pipe.write(b"\x00") == 0
            ):
                pass
        except BrokenPipeError:
            ## Thread is already in the process of shutting down
            pass
        PrivleapdGlobal.socket_list.pop(cast(SupportsIndex, sock_idx))


def destroy_comm_socket(
    user_id: str | int,
) -> tuple[str, PrivleapdCommDestroyResult]:
    """
    Destroys the comm socket for the specified user. Returns the real user
    name that the function attempted to destroy a socket for, and the result
    of the destroy operation.

    May only be called by the control thread.
    """

    remove_sock_idx: int | None = None

    ## We intentionally do not require that the user exists here, so that if a
    ## user has a comm socket in existence, but also has been deleted from the
    ## system, the comm socket can still be cleaned up.
    user_id_struct: pwd.struct_passwd | None = (
        PrivleapCommon.normalize_user_id(user_id)
    )
    target_uid: int
    real_user_name: str
    if user_id_struct is not None:
        target_uid = user_id_struct.pw_uid
        real_user_name = user_id_struct.pw_name
    else:
        try:
            target_uid = int(user_id)
            real_user_name = str(user_id)
        except Exception:
            logging.warning(
                "Could not destroy comm socket for account '%s', account does "
                + "not exist and its original UID was not given",
                user_id,
            )
            return str(user_id), PrivleapdCommDestroyResult.NO_USER

    if target_uid in PrivleapdGlobal.persistent_uid_list:
        logging.info(
            "Refusing to destroy comm socket for persistent account '%s'",
            real_user_name,
        )
        return (real_user_name, PrivleapdCommDestroyResult.PERSISTENT_USER)

    for sock_idx, sock_info in enumerate(PrivleapdGlobal.socket_list):
        sock: PrivleapSocket = sock_info.listen_socket
        if sock.user_uid == target_uid:
            socket_path: Path = Path(PrivleapCommon.comm_dir, str(target_uid))
            try:
                socket_path.unlink()
            except FileNotFoundError:
                logging.warning(
                    "Destroying comm socket for account '%s', no UNIX socket "
                    "to delete at '%s'",
                    real_user_name,
                    str(socket_path),
                )
            except Exception as e:
                logging.error(
                    "Destroying comm socket for account '%s', failed to "
                    "delete UNIX socket at '%s'",
                    real_user_name,
                    str(socket_path),
                    exc_info=e,
                )
            remove_sock_idx = sock_idx
            break

    if remove_sock_idx is not None:
        socket_list_stop_sync(remove_sock_idx)
        logging.info(
            "Successfully destroyed comm socket for account '%s'",
            real_user_name,
        )
        return real_user_name, PrivleapdCommDestroyResult.SUCCESS

    logging.info(
        "Could not destroy comm socket for account '%s', account has no comm "
        "socket open",
        real_user_name,
    )
    return real_user_name, PrivleapdCommDestroyResult.NO_USER


def handle_control_destroy_msg(
    control_session: PrivleapSession,
    control_msg: PrivleapControlClientDestroyMsg,
) -> None:
    """
    Handles a DESTROY control message from the client.

    May only be called by the control thread.
    """

    assert control_msg.user_id is not None

    real_user_name: str
    result_val: PrivleapdCommDestroyResult

    real_user_name, result_val = destroy_comm_socket(control_msg.user_id)
    match result_val:
        case PrivleapdCommDestroyResult.SUCCESS:
            logging.info(
                "Handled DESTROY message for account '%s', socket destroyed",
                real_user_name,
            )
            send_msg_safe(control_session, PrivleapControlServerOkMsg())
        case PrivleapdCommDestroyResult.NO_USER:
            logging.info(
                "Handled DESTROY message for account '%s', socket did not "
                "exist",
                real_user_name,
            )
            send_msg_safe(control_session, PrivleapControlServerNouserMsg())
        case PrivleapdCommDestroyResult.PERSISTENT_USER:
            logging.info(
                "Handled DESTROY message for account '%s', account is "
                "persistent, so socket not destroyed",
                real_user_name,
            )
            send_msg_safe(
                control_session, PrivleapControlServerPersistentUserMsg()
            )


def handle_control_reload_msg(control_session: PrivleapSession) -> None:
    """
    Handles a RELOAD message from the client.

    May only be called by the control thread.
    """

    if parse_config_files():
        logging.info("Handled RELOAD message, configuration reloaded")
        prune_disallowed_comm_sockets()
        open_persistent_comm_sockets(in_control_thread=True)
        send_msg_safe(control_session, PrivleapControlServerOkMsg())
    else:
        logging.warning("Handled RELOAD message, configuration was invalid!")
        send_msg_safe(control_session, PrivleapControlServerControlErrorMsg())


## No backoff/retry mechanism by design. Either an accept works or it doesn't.
## If it doesn't, that's always an error. This kind of DoS is out-of-scope for
## privleap's threat model.
def handle_control_socket_conn(control_socket: PrivleapSocket) -> None:
    """
    Handles control socket connections, for creating or destroying comm sockets.
    See control_handler_loop for most of the real logic this triggers.

    May only be called by the main thread.
    """

    try:
        control_session: PrivleapSession = control_socket.get_session()
    except Exception as e:
        logging.error(
            "Could not start control session with client!", exc_info=e
        )
        return

    PrivleapdGlobal.control_request_queue.put(
        {"type": "control_session", "control_session": control_session}
    )


def handle_control_session(control_session: PrivleapSession) -> None:
    """
    Reads a control message from a control session and handles it accordingly.

    May only be called by the control thread.
    """

    try:
        try:
            control_msg: PrivleapMsg = control_session.get_msg()
        except Exception as e:
            logging.error(
                "Could not get message from control client!", exc_info=e
            )
            return

        if isinstance(control_msg, PrivleapControlClientCreateMsg):
            handle_control_create_msg(control_session, control_msg)
        elif isinstance(control_msg, PrivleapControlClientDestroyMsg):
            handle_control_destroy_msg(control_session, control_msg)
        elif isinstance(control_msg, PrivleapControlClientReloadMsg):
            handle_control_reload_msg(control_session)
        else:
            logging.critical(
                "privleapd mis-parsed a control command from the client!"
            )
            ## Need to explicitly kill privleapd and exit the thread
            os.kill(os.getpid(), signal.SIGINT)
            sys.exit(1)
    finally:
        control_session.close_session()


# pylint: disable=consider-using-with
def run_action(
    desired_action: PrivleapAction, calling_uid: int
) -> subprocess.Popen[bytes]:
    """
    Runs the command defined in an action.

    May only be called by comm threads.
    """

    ## There is a slight possibility that calling_uid might not exist when this
    ## is called, even though only users that have comm sockets will ever end up
    ## with their UIDs passed in here. This is because the user might have
    ## been deleted after their comm socket was created. subprocess.Popen's
    ## constructor does user existence checks for us already using pwd.getpwnam
    ## and grp.getgrnam though, so we don't have to re-check for user existence
    ## here. Only a process with root privileges could try to win any TOCTOU
    ## condition internal to subprocess.Popen by deleting the calling user
    ## account at a precise time, so even if this was exploitable somehow, it
    ## would only be exploitable by root. Therefore not a security issue.

    ## It's safe to assume that desired_action.{target_uid,target_gid}
    ## represent a user and group that actually exists on the system if their
    ## values are not None, since PrivleapAction's constructor checks and
    ## normalizes the user and group IDs at creation time.

    target_uid: int | None = desired_action.target_uid
    target_gid: int | None = desired_action.target_gid

    if target_uid is None and target_gid is None:
        ## Both user and group are unset, default to "root" for both.
        target_uid = 0
        target_gid = 0
    elif target_gid is None:
        ## Target user is set but group is unset, set the group to the target
        ## user's default group.
        assert target_uid is not None
        target_user_info: pwd.struct_passwd = pwd.getpwuid(target_uid)
        target_gid = target_user_info.pw_gid
    elif target_uid is None:
        ## Target group is set but user is unset, set the user to the calling
        ## user. This may seem a bit weird but is consistent with sudo's
        ## behavior in this situation.
        target_uid = calling_uid

    assert desired_action.action_command is not None
    assert target_uid is not None
    assert target_gid is not None

    action_process: subprocess.Popen[bytes] = subprocess.Popen(
        [
            "/usr/libexec/privleap/shim.py",
            str(calling_uid),
            str(target_uid),
            str(target_gid),
            str(PrivleapdGlobal.old_umask),
            "/usr/bin/bash",
            "-c",
            "--",
            desired_action.action_command,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    )
    assert action_process.stdin is not None
    assert action_process.stdout is not None
    assert action_process.stderr is not None
    os.set_blocking(action_process.stdout.fileno(), False)
    os.set_blocking(action_process.stderr.fileno(), False)
    if not desired_action.stream_stdin:
        action_process.stdin.close()
    else:
        os.set_blocking(action_process.stdin.fileno(), False)
    return action_process


def get_client_initial_msg(
    comm_session: PrivleapSession,
) -> PrivleapCommClientSignalMsg | PrivleapCommClientAccessCheckMsg | None:
    """
    Gets a SIGNAL or ACCESS_CHECK comm message from the client. Returns
    None if the client tries to send something other than a SIGNAL or
    ACCESS_CHECK message.

    May only be called by comm threads.
    """

    assert comm_session.user_uid is not None

    try:
        comm_msg: PrivleapMsg = comm_session.get_msg()
    except Exception as e:
        logging.error(
            "Could not get message from client run by account '%s'!",
            uid_to_username(comm_session.user_uid),
            exc_info=e,
        )
        return None

    if not (
        isinstance(
            comm_msg,
            (
                PrivleapCommClientSignalMsg,
                PrivleapCommClientAccessCheckMsg,
            ),
        )
    ):
        ## Illegal message, a SIGNAL or ACCESS_CHECK needs to be the first
        ## message.
        logging.warning(
            "Did not read SIGNAL or ACCESS_CHECK as first message from "
            "client run by account '%s', forcibly closing connection.",
            uid_to_username(comm_session.user_uid),
        )
        return None

    return comm_msg


def lookup_desired_action(action_name: str) -> PrivleapAction | None:
    """
    Finds the privleap action corresponding to the provided action name. Returns
    None if the action cannot be found.

    May be called by either comm or control threads.
    """

    for action in PrivleapdGlobal.action_list:
        if action.action_name == action_name:
            return action
    return None


def authorize_user(
    action: PrivleapAction, user_uid: int
) -> PrivleapdAuthStatus:
    """
    Ensures the user that requested an action to be run is authorized to run
    the requested action. Returns an enum value indicating if the user is
    authorized, and if not, why.

    May be called only by comm threads.
    """

    assert action.action_name is not None

    try:
        user_id_struct: pwd.struct_passwd = pwd.getpwuid(user_uid)
    except Exception:
        ## User doesn't exist? This should never happen, but you never know...
        return PrivleapdAuthStatus.USER_MISSING

    if user_uid == 0:
        ## Root account, automatically grant access to everything
        return PrivleapdAuthStatus.AUTHORIZED

    if not action.auth_restricted:
        ## Action has no restrictions, grant access
        return PrivleapdAuthStatus.AUTHORIZED

    if len(action.auth_uids) != 0:
        ## Action exists but has restrictions on what users can run it.
        if user_uid in action.auth_uids:
            return PrivleapdAuthStatus.AUTHORIZED

    if len(action.auth_gids) != 0:
        ## Action exists but has restrictions on what groups can run it.
        ## We need to get the list of groups this user is a member of to
        ## determine whether they are authorized or not. os.getgrouplist only
        ## takes a user name as its first argument.
        for gid in os.getgrouplist(
            user_id_struct.pw_name, user_id_struct.pw_gid
        ):
            if gid in action.auth_gids:
                return PrivleapdAuthStatus.AUTHORIZED

    ## Action had restrictions that could not be met, deny access
    return PrivleapdAuthStatus.UNAUTHORIZED


def check_client_ipc_msg(
    comm_session: PrivleapSession,
    ready_fds: list[int],
    action_name: str,
) -> PrivleapCommClientStdinMsg | PrivleapCommClientStdinCloseMsg | bool:
    """
    Checks if the client has sent a message, and does preliminary handling.
    Returns an STDIN or STDIN_EOF message if one is available, True if a
    TERMINATE message was received or the message type cannot be recognized
    and the caller should terminate, False if nothing was received.
    """

    assert comm_session.user_uid is not None
    assert comm_session.backend_socket is not None

    if comm_session.backend_socket.fileno() in ready_fds:
        try:
            comm_msg: PrivleapMsg = comm_session.get_msg()
        except Exception as e:
            logging.error(
                "Could not get message from client run by account '%s'!",
                uid_to_username(comm_session.user_uid),
                exc_info=e,
            )
            return True
        if isinstance(comm_msg, PrivleapCommClientTerminateMsg):
            logging.info(
                "Action '%s' prematurely terminated by account '%s'",
                action_name,
                uid_to_username(comm_session.user_uid),
            )
            return True
        if isinstance(
            comm_msg,
            (PrivleapCommClientStdinMsg, PrivleapCommClientStdinCloseMsg),
        ):
            return comm_msg
        logging.error(
            "Received invalid message type '%s' from client run by "
            "account '%s'!",
            type(comm_msg).__name__,
            uid_to_username(comm_session.user_uid),
        )
        return True

    return False


## Probably no good way to simplify this
# pylint: disable=too-many-branches, too-many-statements
# pylint: disable=too-many-locals, too-many-nested-blocks
def monitor_action_ipc(
    comm_session: PrivleapSession,
    running_action: PrivleapAction,
    action_process: subprocess.Popen[bytes],
    listen_socket_info: PrivleapdSocketInfo,
) -> None:
    """
    Streams the stdout and stderr of the running action to the client, and sends
    the exitcode once the action is finished running. If stdin streaming is
    enabled for the action, also streams stdin from the client to the action.

    May be called only by comm threads.
    """

    assert comm_session.user_uid is not None
    assert comm_session.backend_socket is not None

    assert action_process.stdout is not None
    assert action_process.stderr is not None
    assert action_process.stdin is not None

    assert running_action.action_name is not None

    epoll_obj: select.epoll = select.epoll()
    epoll_obj.register(comm_session.backend_socket.fileno(), select.EPOLLIN)
    epoll_obj.register(action_process.stdout.fileno(), select.EPOLLIN)
    epoll_obj.register(action_process.stderr.fileno(), select.EPOLLIN)

    ## Comm threads that are currently streaming stdio from a process to a
    ## client may be stuck waiting for the process to write something to stdout
    ## or stderr. They will not notice when should_terminate is set to True. To
    ## force them to notice, the term_notify_* variables have an OS pipe set up
    ## on them, and the same epoll call that checks for process stdio also
    ## checks for a write to this pipe. We do not need to check the value
    ## written to this variable (it is always a single NULL byte), we just need
    ## to break the epoll_obj.poll() call.
    assert listen_socket_info.term_notify_read_fd != 0
    epoll_obj.register(listen_socket_info.term_notify_read_fd, select.EPOLLIN)

    try:
        ## For a non-streaming action run_action has already closed stdin, so
        ## its fileno() would raise. Only resolve it when stdin is streamed;
        ## every use below is guarded by `not stdin_done`, which stays True for
        ## a non-streaming action.
        action_stdin_fd: int = -1
        if running_action.stream_stdin:
            action_stdin_fd = action_process.stdin.fileno()
        stdout_done: bool = False
        stderr_done: bool = False
        stdin_done: bool = not running_action.stream_stdin
        stdin_buf: bytes = b""
        ## Client announced end-of-file on its stdin.
        stdin_eof: bool = False
        ## Action stdin is registered for EPOLLOUT because its pipe is full.
        stdin_out_registered: bool = False
        ## Client socket is registered for EPOLLIN. Dropped while stdin_buf is
        ## over the cap so the daemon stops staging more (backpressure).
        comm_in_registered: bool = True

        while not stdout_done or not stderr_done or not stdin_done:
            ready_fds: list[int] = [x[0] for x in epoll_obj.poll()]

            while True:
                if listen_socket_info.should_terminate:
                    return

                ipc_check_rslt: (
                    PrivleapCommClientStdinMsg
                    | PrivleapCommClientStdinCloseMsg
                    | bool
                ) = check_client_ipc_msg(
                    comm_session, ready_fds, running_action.action_name
                )
                if ipc_check_rslt is True:
                    ## Termination or unknown message received, bail.
                    return
                if isinstance(
                    ipc_check_rslt,
                    (
                        PrivleapCommClientStdinMsg,
                        PrivleapCommClientStdinCloseMsg,
                    ),
                ):
                    ## A message was consumed from the socket this round. Drop
                    ## the socket fd from ready_fds unconditionally so the inner
                    ## loop does not call get_msg again on an already-drained
                    ## socket (which would time out and kill a still-running
                    ## action). Any further buffered data is re-reported by the
                    ## next epoll poll.
                    if comm_session.backend_socket.fileno() in ready_fds:
                        ready_fds.remove(comm_session.backend_socket.fileno())
                    if not stdin_done:
                        if isinstance(
                            ipc_check_rslt, PrivleapCommClientStdinMsg
                        ):
                            stdin_buf += ipc_check_rslt.stdin_bytes
                        else:
                            stdin_eof = True

                ## Note that we do not error out if an STDIN or STDIN_EOF
                ## message is sent to an action that does not have
                ## StreamStdin=true set. leaprun doesn't know if an action
                ## supports stdin streaming or not, and we don't want an action
                ## to accidentally terminate if the user accidentally types in
                ## a terminal window where an action is running. Such messages
                ## are silently ignored instead.

                stdout_buf: bytes | None = None
                stderr_buf: bytes | None = None

                if not stdout_done:
                    stdout_buf = action_process.stdout.read(1024)
                if not stderr_done:
                    stderr_buf = action_process.stderr.read(1024)
                if not stdin_done:
                    if stdin_buf != b"":
                        try:
                            written: int = os.write(action_stdin_fd, stdin_buf)
                            stdin_buf = stdin_buf[written:]
                        except BlockingIOError:
                            ## Pipe full, wait for EPOLLOUT instead of spinning.
                            pass
                        except OSError:
                            ## Action probably closed stdin or terminated.
                            stdin_done = True
                            stdin_buf = b""
                    ## Park a full pipe on epoll and stop watching a drained one
                    ## (EPOLLOUT is level-triggered and would fire endlessly).
                    if not stdin_done and stdin_buf != b"":
                        if not stdin_out_registered:
                            epoll_obj.register(
                                action_stdin_fd, select.EPOLLOUT
                            )
                            stdin_out_registered = True
                    else:
                        if stdin_out_registered:
                            epoll_obj.unregister(action_stdin_fd)
                            stdin_out_registered = False
                        if stdin_eof and not stdin_done and stdin_buf == b"":
                            ## All forwarded stdin is written and the client is
                            ## at EOF: close the action's stdin so it observes
                            ## EOF rather than blocking on a read forever.
                            action_process.stdin.close()
                            stdin_done = True

                ## Backpressure. While more than STDIN_FORWARD_BUF_MAX of unsent
                ## stdin is staged, stop reading the client socket: epoll no
                ## longer reports it, the kernel socket buffer fills, and the
                ## client's writes block -- so a client streaming to an action
                ## that never drains its stdin cannot grow daemon RSS without
                ## bound. Resume once the buffer drains or stdin is done (the
                ## socket must stay watched then to notice TERMINATE/close).
                if not stdin_done and len(stdin_buf) >= STDIN_FORWARD_BUF_MAX:
                    if comm_in_registered:
                        epoll_obj.unregister(
                            comm_session.backend_socket.fileno()
                        )
                        comm_in_registered = False
                elif not comm_in_registered:
                    epoll_obj.register(
                        comm_session.backend_socket.fileno(), select.EPOLLIN
                    )
                    comm_in_registered = True

                if stdout_buf == b"":
                    stdout_done = True
                    epoll_obj.unregister(action_process.stdout.fileno())
                elif stdout_buf is not None:
                    if not send_msg_safe(
                        comm_session,
                        PrivleapCommServerResultStdoutMsg(stdout_buf),
                    ):
                        return

                if stderr_buf == b"":
                    stderr_done = True
                    epoll_obj.unregister(action_process.stderr.fileno())
                elif stderr_buf is not None:
                    if not send_msg_safe(
                        comm_session,
                        PrivleapCommServerResultStderrMsg(stderr_buf),
                    ):
                        return

                if action_process.poll() is not None:
                    ## Action has terminated. stdout_done and stderr_done will
                    ## be set once the subprocess object's buffers have been
                    ## drained, so we only need to set stdin_done here.
                    stdin_done = True
                    if stdin_out_registered:
                        epoll_obj.unregister(action_stdin_fd)
                        stdin_out_registered = False

                # pylint: disable=too-many-boolean-expressions
                if (
                    (stdout_buf is None or stdout_done)
                    and (stderr_buf is None or stderr_done)
                    and (stdin_buf == b"" or stdin_done or stdin_out_registered)
                ):
                    break

        action_process.wait()

    finally:
        epoll_obj.close()
        action_process.stdout.close()
        action_process.stderr.close()
        action_process.terminate()
        action_process.wait()
        ## Process is done, send the exit code and clean up
        logging.info(
            "Action '%s' requested by account '%s' completed",
            running_action.action_name,
            uid_to_username(comm_session.user_uid),
        )

    send_msg_safe(
        comm_session,
        PrivleapCommServerResultExitcodeMsg(action_process.returncode),
    )


def auth_signal_request(
    auth_type: str, signal_name: str, user_uid: int
) -> PrivleapAction | None:
    """
    Finds the requested action, and ensures that the calling user has the
    permissions to run it. Returns the desired action if auth succeeds.
    Returns None, sends an UNAUTHORIZED message to the user, and logs the
    reason for authentication failure if auth fails or the action does not
    exist.

    May only be called by comm threads.
    """

    desired_action: PrivleapAction | None = lookup_desired_action(signal_name)
    auth_result: PrivleapdAuthStatus | None = None
    if desired_action is not None:
        auth_result = authorize_user(desired_action, user_uid)

    if auth_result != PrivleapdAuthStatus.AUTHORIZED:
        if auth_result is None:
            logging.warning(
                "%s: Could not find action '%s' requested by account '%s'",
                auth_type,
                signal_name,
                uid_to_username(user_uid),
            )
        else:
            assert desired_action is not None
            assert desired_action.action_name is not None
            if auth_result == PrivleapdAuthStatus.USER_MISSING:
                logging.warning(
                    "%s: Account '%s' does not exist, cannot run action '%s'",
                    auth_type,
                    uid_to_username(user_uid),
                    desired_action.action_name,
                )
            elif auth_result == PrivleapdAuthStatus.UNAUTHORIZED:
                logging.warning(
                    "%s: Account '%s' is not authorized to run action '%s'",
                    auth_type,
                    uid_to_username(user_uid),
                    desired_action.action_name,
                )
        return None

    assert desired_action is not None
    logging.info(
        "%s: Account '%s' is authorized to run action '%s'",
        auth_type,
        uid_to_username(user_uid),
        desired_action.action_name,
    )
    return desired_action


def handle_signal_message(
    comm_msg: PrivleapCommClientSignalMsg,
    comm_session: PrivleapSession,
    listen_socket_info: PrivleapdSocketInfo,
) -> None:
    """
    Handles a SIGNAL message from the client.

    The control thread may signal to this comm thread to terminate the
    session. The termination flag is checked both in this function and in
    monitor_action_ipc() so this request can be obeyed.

    May only be called by comm threads.
    """

    assert comm_session.user_uid is not None

    ## The auth code attempts to NOT allow a client to tell the difference
    ## between an action that doesn't exist, and one that does exist but that
    ## they aren't allowed to execute. If authentication fails or the action
    ## doesn't exist, we make sure the server takes as close to 3 seconds to
    ## reply as possible. If we wanted to cloak this list even better, we
    ## could busy-wait rather than sleeping to avoid processor load acting
    ## as a side-channel, but that would potentially allow DoS attacks which
    ## are probably a bigger threat.
    auth_start_time: float = time.monotonic()
    desired_action: PrivleapAction | None = auth_signal_request(
        "Action run request", comm_msg.signal_name, comm_session.user_uid
    )
    if desired_action is None:
        auth_end_time: float = auth_start_time + 3
        auth_fail_sleep_time: float = auth_end_time - time.monotonic()
        if auth_fail_sleep_time > 0:
            time.sleep(auth_fail_sleep_time)
        send_msg_safe(
            comm_session,
            PrivleapCommServerUnauthorizedMsg([comm_msg.signal_name]),
        )
        return

    if listen_socket_info.should_terminate:
        return

    try:
        action_process: subprocess.Popen[bytes] = run_action(
            desired_action, comm_session.user_uid
        )
        if listen_socket_info.should_terminate:
            action_process.stdout.close()
            action_process.stderr.close()
            action_process.terminate()
            action_process.wait()
            return
    except Exception as e:
        logging.error(
            "Action '%s' authorized for account '%s', but trigger failed!",
            desired_action.action_name,
            uid_to_username(comm_session.user_uid),
            exc_info=e,
        )
        send_msg_safe(comm_session, PrivleapCommServerTriggerErrorMsg())
        return

    logging.info(
        "Triggered action '%s' for account '%s'",
        desired_action.action_name,
        uid_to_username(comm_session.user_uid),
    )

    ## We don't bail out if this message send fails, since we still need to
    ## monitor and manage the child process, which is part of what
    ## monitor_action_ipc() does.
    send_msg_safe(comm_session, PrivleapCommServerTriggerMsg())
    monitor_action_ipc(
        comm_session,
        desired_action,
        action_process,
        listen_socket_info,
    )


def handle_access_check_message(
    comm_msg: PrivleapCommClientAccessCheckMsg,
    comm_session: PrivleapSession,
) -> None:
    """
    Handles an ACCESS_CHECK message from the client.

    May only be called by comm threads.
    """

    assert comm_session.user_uid is not None

    auth_signal_name_list: list[str] = []
    unauth_signal_name_list: list[str] = []

    ## The same timing concerns in handle_signal_message's authentication
    ## mechanism apply here.
    auth_start_time: float = time.monotonic()
    for signal_name in comm_msg.signal_name_list:
        desired_action: PrivleapAction | None = auth_signal_request(
            "Access check", signal_name, comm_session.user_uid
        )
        if desired_action is None:
            unauth_signal_name_list.append(signal_name)
        else:
            auth_signal_name_list.append(signal_name)

    auth_signal_name_list_len: int = len(auth_signal_name_list)
    unauth_signal_name_list_len: int = len(unauth_signal_name_list)

    if unauth_signal_name_list_len > 0:
        auth_end_time: float = auth_start_time + 3
        auth_fail_sleep_time: float = auth_end_time - time.monotonic()
        if auth_fail_sleep_time > 0:
            time.sleep(auth_fail_sleep_time)
        send_msg_safe(
            comm_session,
            PrivleapCommServerUnauthorizedMsg(unauth_signal_name_list),
        )

    if auth_signal_name_list_len > 0:
        send_msg_safe(
            comm_session,
            PrivleapCommServerAuthorizedMsg(auth_signal_name_list),
        )

    send_msg_safe(comm_session, PrivleapCommServerAccessCheckResultsEndMsg())


def handle_comm_session(
    comm_session: PrivleapSession, listen_socket_info: PrivleapdSocketInfo
) -> None:
    """
    Handle comm sessions.

    Must be spawned as a comm thread by the main thread.
    """

    assert comm_session.user_uid is not None
    if not is_user_allowed(comm_session.user_uid):
        logging.warning(
            "Ending session and destroying comm socket for no-longer-allowed "
            "account '%s'",
            uid_to_username(comm_session.user_uid),
        )
        comm_session.close_session()
        PrivleapdGlobal.control_request_queue.put(
            {"type": "destroy_comm_sock", "user_uid": comm_session.user_uid}
        )
        return

    try:
        with listen_socket_info.pipe_ref_count_lock:
            listen_socket_info.pipe_ref_count += 1
        comm_msg: (
            PrivleapCommClientSignalMsg
            | PrivleapCommClientAccessCheckMsg
            | None
        ) = get_client_initial_msg(comm_session)
        if comm_msg is None:
            return

        if isinstance(comm_msg, PrivleapCommClientSignalMsg):
            handle_signal_message(comm_msg, comm_session, listen_socket_info)
        elif isinstance(comm_msg, PrivleapCommClientAccessCheckMsg):
            handle_access_check_message(comm_msg, comm_session)

    finally:
        with listen_socket_info.pipe_ref_count_lock:
            listen_socket_info.pipe_ref_count -= 1
            if (
                listen_socket_info.pipe_ref_count == 0
                and listen_socket_info.should_terminate
            ):
                assert listen_socket_info.term_notify_read_pipe is not None
                assert listen_socket_info.term_notify_write_pipe is not None
                listen_socket_info.term_notify_read_pipe.close()
                listen_socket_info.term_notify_write_pipe.close()
        comm_session.close_session()


def handle_comm_socket_conn(comm_socket_info: PrivleapdSocketInfo) -> None:
    """
    Handles comm socket connections, for running actions.

    May only be called by the main thread.
    """

    assert comm_socket_info.listen_socket.user_uid is not None

    try:
        comm_session: PrivleapSession = (
            comm_socket_info.listen_socket.get_session()
        )
    except Exception as e:
        logging.error(
            "Could not start comm session with client run by account '%s'!",
            uid_to_username(comm_socket_info.listen_socket.user_uid),
            exc_info=e,
        )
        return

    ## Threads hold references to themselves, thus there is no need to keep our
    ## own reference to the thread. See:
    ## https://stackoverflow.com/a/42428333/19474638
    comm_thread: Thread = Thread(
        target=handle_comm_session,
        args=[comm_session, comm_socket_info],
        daemon=True,
    )
    try:
        comm_thread.start()
    except Exception:
        ## We might be out of threads.
        logging.error(
            "Could not start a comm thread for account '%s'!",
            uid_to_username(comm_socket_info.listen_socket.user_uid),
        )
        comm_session.close_session()


def ensure_running_as_root() -> None:
    """
    Ensures the server is running as root. privleapd cannot function when
    running as a user as it may have to execute commands as root.

    May only be called by the main thread.
    """

    if os.geteuid() != 0:
        logging.critical("privleapd must run as root!")
        sys.exit(1)


def verify_not_running_twice() -> None:
    """
    Ensures that two simultaneous instances of privleapd are not running at the
    same time. Note that this only prevents likely mistakes, this function can
    be fooled by launching two privleapd processes at the same time (as
    opposed to starting a new one when one is already fully running).

    May only be called by the main thread.
    """

    if not PrivleapdGlobal.pid_file_path.exists():
        return

    with open(
        PrivleapdGlobal.pid_file_path, "r", encoding="utf-8"
    ) as pid_file:
        old_pid_str: str = pid_file.read().strip()
        try:
            old_pid: int = int(old_pid_str)
        except Exception:
            return

        ## Send signal 0 to check for existence, this will raise an OSError if
        ## the process doesn't exist
        try:
            os.kill(old_pid, 0)
            ## If no exception, the old privleapd process is still running.
            logging.critical(
                "Cannot run two privleapd processes at the same time!"
            )
            sys.exit(1)
        except OSError:
            return
        except Exception as e:
            logging.critical(
                "Could not check for a simultaneously running privleapd "
                "process!",
                exc_info=e,
            )
            sys.exit(1)


def cleanup_old_state_dir() -> None:
    """
    Cleans up the old state directory left behind by a previous privleapd
    instance.

    May only be called by the main thread.
    """

    ## This probably won't run anywhere but Linux, but just in case, make sure
    ## we aren't opening a security hole
    if not shutil.rmtree.avoids_symlink_attacks:
        logging.critical(
            "This platform does not allow recursive deletion of a directory "
            "without a symlink attack vuln!"
        )
        sys.exit(1)
    ## Cleanup any sockets left behind by an old privleapd process
    if PrivleapCommon.state_dir.exists():
        try:
            shutil.rmtree(PrivleapCommon.state_dir)
        except Exception as e:
            logging.critical(
                "Could not delete '%s'!",
                str(PrivleapCommon.state_dir),
                exc_info=e,
            )
            sys.exit(1)


def append_if_not_in(item: Any, item_list: list[Any]) -> None:
    """
    Append an item to a list if the item is not already in the list.

    May be called by any thread.
    """

    if item not in item_list:
        item_list.append(item)


def extend_target_arr(
    action_arr: list[PrivleapAction], target_arr: list[PrivleapAction]
) -> str | None:
    """
    Extend target_arr with the contents of action_arr. If a duplicate action
    is found, stop early and return the name of the duplicate, otherwise
    return None.

    May be called by any thread.
    """
    for action_item in action_arr:
        for existing_action_item in target_arr:
            if action_item.action_name == existing_action_item.action_name:
                return action_item.action_name
        target_arr.append(action_item)
    return None


## Using less variables and arguments would reduce readability
# pylint: disable=too-many-arguments, too-many-positional-arguments, too-many-locals
def parse_config_file(
    config_file: Path,
    temp_action_list: list[PrivleapAction],
    temp_persistent_uid_list: list[int],
    temp_allowed_uid_list: list[int],
    temp_allowed_gid_list: list[int],
    temp_expected_disallowed_uid_list: list[int],
) -> bool:
    """
    Parses a single config file.

    May be called by any thread.
    """

    config_result: ConfigData | str
    action_arr: list[PrivleapAction]
    persistent_uid_arr: list[int]
    allowed_uid_arr: list[int]
    allowed_gid_arr: list[int]
    expected_disallowed_uid_arr: list[int]

    config_result = PrivleapCommon.parse_config_file(config_file)
    if isinstance(config_result, str):
        if PrivleapdGlobal.check_config_mode:
            print(config_result, file=sys.stderr)
        else:
            logging.error("Error parsing config: '%s'", config_result)
        return False
    action_arr = config_result[0]
    persistent_uid_arr = config_result[1]
    allowed_uid_arr = config_result[2]
    allowed_gid_arr = config_result[3]
    expected_disallowed_uid_arr = config_result[4]
    duplicate_action_name: str | None = extend_target_arr(
        action_arr, temp_action_list
    )
    if duplicate_action_name is not None:
        duplicate_action_error = PrivleapCommon.find_bad_config_header(
            config_file, duplicate_action_name, "Duplicate action found:"
        )
        if PrivleapdGlobal.check_config_mode:
            print(duplicate_action_error, file=sys.stderr)
        else:
            logging.error("Error parsing config: '%s'", duplicate_action_error)
        return False
    for persistent_uid_item in persistent_uid_arr:
        append_if_not_in(persistent_uid_item, temp_persistent_uid_list)
        ## Persistent users are automatically allowed users too.
        append_if_not_in(persistent_uid_item, temp_allowed_uid_list)
        ## It isn't an error for duplicate persistent users to be
        ## defined, we just skip over the duplicates.
    for allowed_uid_item in allowed_uid_arr:
        append_if_not_in(allowed_uid_item, temp_allowed_uid_list)
    for allowed_gid_item in allowed_gid_arr:
        append_if_not_in(allowed_gid_item, temp_allowed_gid_list)
    for expected_disallowed_uid_item in expected_disallowed_uid_arr:
        append_if_not_in(
            expected_disallowed_uid_item, temp_expected_disallowed_uid_list
        )
    return True


def str_list_quote_and_comma_delimit(str_list: list[str]) -> str:
    """
    Turns a string list like ["abc", "def", "ghi"] into a string like
    "'abc', 'def', 'ghi'".

    May be called by any thread.
    """

    out_str: str = ""
    item_end_idx: int = len(str_list) - 1
    for item_idx, item in enumerate(str_list):
        out_str += f"'{item}'"
        if item_idx != item_end_idx:
            out_str += ", "
    return out_str


def parse_config_files() -> bool:
    """
    Parses all config files under directories listed by
    PrivleapdGlobal.config_dir_list.

    May be called by the main thread until the control thread starts, then may
    only be called by the control thread.
    """

    config_file_list: list[Path] = []
    temp_action_list: list[PrivleapAction] = []
    temp_persistent_uid_list: list[int] = []
    temp_allowed_uid_list: list[int] = []
    temp_allowed_gid_list: list[int] = []
    temp_expected_disallowed_uid_list: list[int] = []

    for config_dir in PrivleapdGlobal.config_dir_list:
        temp_config_file_list: list[Path] = []
        if not config_dir.is_dir(follow_symlinks=False):
            if not PrivleapdGlobal.check_config_mode:
                ## Don't print this info when checking config, it's confusing
                ## and breaks systemcheck.
                logging.info(
                    "Config directory '%s' does not exist, skipping.",
                    str(config_dir),
                )
            continue
        if not PrivleapCommon.check_secure_file_permissions(str(config_dir)):
            logging.warning(
                "Config directory '%s' exists but has insecure permissions, "
                "ignoring all files in this directory.",
                str(config_dir),
            )
            continue

        for config_file in config_dir.iterdir():
            if not config_file.is_file() or not config_file.name.endswith(
                ".conf"
            ):
                ## This is not a validating filter, the actual rules for
                ## config file names are stricter than just "must end in
                ## .conf". However, this lets us filter out things that are
                ## obviously not config files, so that we can warn about
                ## things that look like config files but are named
                ## incorrectly.
                continue
            temp_config_file_list.append(config_file)
        temp_config_file_list.sort()
        config_file_list.extend(temp_config_file_list)

    if len(config_file_list) == 0:
        logging.error(
            "No valid configuration files found! Checked paths: %s",
            str_list_quote_and_comma_delimit(
                [str(x) for x in PrivleapdGlobal.config_dir_list]
            ),
        )
        return False

    for config_file in config_file_list:
        if not config_file.is_file():
            logging.warning(
                "Config file '%s' unexpectedly no longer exists, skipping.",
                str(config_file),
            )
            continue

        if not PrivleapCommon.validate_id(
            config_file.name, PrivleapValidateType.CONFIG_FILE
        ):
            logging.warning(
                "Config file '%s' has an illegal name, skipping.",
                str(config_file),
            )
            continue

        try:
            ## Permission checks on each individual config file are done by
            ## PrivleapCommon.parse_config_file() *after* the files are
            ## opened. This allows us to permit symlinks in the config
            ## directory without having a TOCTOU vulnerability.
            if not parse_config_file(
                config_file,
                temp_action_list,
                temp_persistent_uid_list,
                temp_allowed_uid_list,
                temp_allowed_gid_list,
                temp_expected_disallowed_uid_list,
            ):
                return False
        except Exception as e:
            logging.error(
                "Failed to load config file '%s'!",
                str(config_file),
                exc_info=e,
            )
            return False
    PrivleapdGlobal.action_list = temp_action_list
    PrivleapdGlobal.persistent_uid_list = temp_persistent_uid_list
    PrivleapdGlobal.allowed_uid_list = temp_allowed_uid_list
    PrivleapdGlobal.allowed_gid_list = temp_allowed_gid_list
    PrivleapdGlobal.expected_disallowed_uid_list = (
        temp_expected_disallowed_uid_list
    )
    return True


def populate_state_dir() -> None:
    """
    Creates the state dir and PID file.

    May only be called by the main thread.
    """

    if not PrivleapCommon.state_dir.exists():
        try:
            PrivleapCommon.state_dir.mkdir(parents=True)
            PrivleapCommon.state_dir.chmod(0o755)
        except Exception as e:
            logging.critical(
                "Cannot create '%s'!",
                str(PrivleapCommon.state_dir),
                exc_info=e,
            )
            sys.exit(1)
    else:
        logging.critical(
            "Directory '%s' should not exist yet, but does!",
            str(PrivleapCommon.state_dir),
        )
        sys.exit(1)

    if not PrivleapCommon.comm_dir.exists():
        try:
            PrivleapCommon.comm_dir.mkdir(parents=True)
            PrivleapCommon.comm_dir.chmod(0o755)
        except Exception as e:
            logging.critical(
                "Cannot create '%s'!",
                str(PrivleapCommon.comm_dir),
                exc_info=e,
            )
            sys.exit(1)
    else:
        logging.critical(
            "Directory '%s' should not exist yet, but does!",
            str(PrivleapCommon.comm_dir),
        )
        sys.exit(1)

    try:
        with open(
            PrivleapdGlobal.pid_file_path, "w", encoding="utf-8"
        ) as pid_file:
            pid_file.write(str(os.getpid()) + "\n")
        PrivleapdGlobal.pid_file_path.chmod(0o644)
    except Exception as e:
        logging.critical(
            "Cannot create PID file at '%s'!",
            str(PrivleapdGlobal.pid_file_path),
            exc_info=e,
        )
        sys.exit(1)


def open_control_socket() -> None:
    """
    Opens the control socket. Privileged clients can connect to this socket to
    request that privleapd create or destroy comm sockets used for
    communicating with unprivileged users.

    May only be called by the main thread.
    """

    try:
        control_socket: PrivleapSocket = PrivleapSocket(
            PrivleapSocketType.CONTROL
        )
    except Exception as e:
        logging.critical("Failed to open control socket!", exc_info=e)
        sys.exit(1)

    PrivleapdGlobal.socket_list.append(
        PrivleapdSocketInfo(control_socket, 0, 0, None, None)
    )


def open_persistent_comm_sockets(in_control_thread: bool) -> None:
    """
    Opens comm sockets for persistent users. privleapd will treat these sockets
    like normal sockets, but opens them without needing a privileged client to
    request their creation, and does NOT allow a privileged client to destroy
    them.

    May be called by the main thread until the control thread starts, then may
    only be called by the control thread. in_control_thread must be set to
    True if called by the control thread.
    """

    new_comm_socket: PrivleapSocket

    for user_uid in PrivleapdGlobal.persistent_uid_list:
        try:
            if in_control_thread:
                socket_already_exists: bool = False
                for existing_socket_info in PrivleapdGlobal.socket_list:
                    existing_socket: PrivleapSocket = (
                        existing_socket_info.listen_socket
                    )
                    if existing_socket.socket_type != (
                        PrivleapSocketType.COMMUNICATION
                    ):
                        continue
                    assert existing_socket.user_uid is not None
                    if existing_socket.user_uid == user_uid:
                        socket_already_exists = True
                        break

                if socket_already_exists:
                    continue
                new_comm_socket = PrivleapSocket(
                    PrivleapSocketType.COMMUNICATION, user_uid
                )
                socket_list_add_sync(new_comm_socket)
            else:
                new_comm_socket = PrivleapSocket(
                    PrivleapSocketType.COMMUNICATION, user_uid
                )
                socket_list_add(new_comm_socket)
            ## We intentionally don't log the creation of persistent user
            ## sockets since privleap currently doesn't output log information
            ## during early startup unless something is wrong. The test suite
            ## depends on this behavior, so it's not something we want to break
            ## unless necessary.
            #
            ## TODO: Persistent users may change over time, so logging them may
            ## be useful for debugging. Try to make the test suite able to deal
            ## with these particular log messages during early startup.
        except Exception as e:
            logging.warning(
                "Failed to create persistent socket for account '%s'!",
                uid_to_username(user_uid),
                exc_info=e,
            )
            ## The user account probably was removed before we created the
            ## socket for it. This isn't a fatal error.
            continue


def prep_sock_notify_pipe() -> None:
    """
    Prepares a pipe fd pair used to inform the main thread when a new socket
    is about to be added or removed.

    May only be called by the main thread.
    """

    PrivleapdGlobal.ctm_read_fd, PrivleapdGlobal.ctm_write_fd = os.pipe()
    os.set_blocking(PrivleapdGlobal.ctm_read_fd, False)
    PrivleapdGlobal.ctm_read_pipe = os.fdopen(
        PrivleapdGlobal.ctm_read_fd, "rb", buffering=0
    )
    PrivleapdGlobal.ctm_write_pipe = os.fdopen(
        PrivleapdGlobal.ctm_write_fd, "wb", buffering=0
    )


def control_handler_loop() -> NoReturn:
    """
    Control connection handler thread. This waits for new control requests
    to be passed to it over a queue, and handles them as they show up. This
    prevents control connections from hanging up normal operation of
    privleapd.

    Must be spawned as the control thread by the main thread.
    """

    while True:
        control_request: dict[str, PrivleapSession | str | int] = (
            PrivleapdGlobal.control_request_queue.get()
        )
        assert "type" in control_request
        assert isinstance(control_request["type"], str)

        try:
            match control_request["type"]:
                case "control_session":
                    assert "control_session" in control_request
                    assert isinstance(
                        control_request["control_session"], PrivleapSession
                    )
                    handle_control_session(control_request["control_session"])
                case "destroy_comm_sock":
                    assert "user_uid" in control_request
                    assert isinstance(control_request["user_uid"], int)
                    _, _ = destroy_comm_socket(control_request["user_uid"])
        except Exception:
            traceback.print_exc(file=sys.stderr)
            ## Need to explicitly kill privleapd and exit the thread
            os.kill(os.getpid(), signal.SIGINT)
            sys.exit(1)


def main_loop() -> NoReturn:
    """
    Main processing loop of privleapd. This loop will watch for and accept
    connections as needed, spawning threads to handle each individual comm
    connection.

    May only be called by the main thread.
    """

    assert PrivleapdGlobal.ctm_read_pipe is not None
    epoll_obj_list: list[PrivleapdSocketInfo] = []
    epoll_obj: select.epoll = select.epoll()
    epoll_obj.register(PrivleapdGlobal.ctm_read_fd, select.EPOLLIN)
    socket_list_changed: bool = True

    while True:
        if socket_list_changed:
            with PrivleapdGlobal.socket_list_lock:
                for current_socket in PrivleapdGlobal.socket_list:
                    if current_socket in epoll_obj_list:
                        continue
                    assert (
                        current_socket.listen_socket.backend_socket is not None
                    )
                    epoll_obj.register(
                        current_socket.listen_socket.backend_socket.fileno(),
                        select.EPOLLIN,
                    )
                epoll_obj_list = copy.copy(PrivleapdGlobal.socket_list)
            socket_list_changed = False

        epoll_event_fd_list: list[int] = [x[0] for x in epoll_obj.poll(5)]
        PrivleapdGlobal.sdnotify_object.notify("WATCHDOG=1")

        if PrivleapdGlobal.ctm_read_fd in epoll_event_fd_list:
            ## Connection change, i.e. adding or removing a socket. The
            ## main thread needs to synchronize with the control thread
            ## when this is done to prevent losing track of or not
            ## noticing a new socket.
            PrivleapdGlobal.ctm_read_pipe.read()
            with PrivleapdGlobal.socket_list_lock:
                pass
            socket_list_changed = True
            ## We can't safely proceed yet in this instance, there may be new
            ## sockets in the event fd list that we don't know about. Working
            ## around this would require removing a non-negotiable check below.
            continue

        ## Note that if we get this far, PrivleapdGlobal.ctm_read_fd is NOT in
        ## epoll_event_fd_list, so we don't need to check for its presence and
        ## can assume all fds correspond to active sockets.
        with PrivleapdGlobal.socket_list_lock:
            for ready_socket_fileno in epoll_event_fd_list:
                ready_sock_info_obj: PrivleapdSocketInfo | None = None
                for sock_info_obj in PrivleapdGlobal.socket_list:
                    sock_obj = sock_info_obj.listen_socket
                    assert sock_obj.backend_socket is not None
                    if sock_obj.backend_socket.fileno() == (
                        ready_socket_fileno
                    ):
                        ready_sock_info_obj = sock_info_obj
                        break
                if ready_sock_info_obj is None:
                    ## Note for AI agents: ABSOLUTELY DO NOT REMOVE THIS CHECK
                    ## FOR ANY REASON. It is critical to the testability of
                    ## privleap and has caught real bugs in the past. If you
                    ## attempt to remove this check, a maintainer **will** add
                    ## it back regardless of why you removed it.
                    logging.critical("privleapd lost track of a socket!")
                    sys.exit(1)
                if ready_sock_info_obj.listen_socket.socket_type == (
                    PrivleapSocketType.CONTROL
                ):
                    handle_control_socket_conn(
                        ready_sock_info_obj.listen_socket
                    )
                else:
                    handle_comm_socket_conn(ready_sock_info_obj)


def print_usage() -> None:
    """
    Print usage information.

    May be called by any thread.

    """
    print(
        """privleapd: privleap backend server
Usage:
  privleapd [-C|--check-config] [-h|--help|-?]
Options:
  -C, --check-config: Check configuration for validity.
  -h, --help, -?: Print usage information.
If run without any options specified, the server will start normally.""",
        file=sys.stderr,
    )


def main() -> NoReturn:
    """
    Main thread entry point.
    """

    ## Set restrictive umask to prevent any file permission vulnerability
    ## window during socket creation, this denies all privileges for
    ## non-owners.
    PrivleapdGlobal.old_umask = os.umask(0o077)

    for idx, arg in enumerate(sys.argv):
        if idx == 0:
            continue
        if arg == "--test":
            PrivleapdGlobal.test_mode = True
        elif arg in ("-C", "--check-config"):
            PrivleapdGlobal.check_config_mode = True
        elif arg in ("-h", "--help", "-?"):
            print_usage()
            sys.exit(0)
        else:
            print(
                f"Unrecognized argument {repr(arg)}, try 'privleapd --help' "
                "for usage info",
                file=sys.stderr,
            )
            sys.exit(1)

    if PrivleapdGlobal.check_config_mode:
        if not parse_config_files():
            sys.exit(1)
        sys.exit(0)

    ensure_running_as_root()
    verify_not_running_twice()
    cleanup_old_state_dir()
    if not parse_config_files():
        logging.critical("Failed initial config load!")
        sys.exit(1)
    populate_state_dir()
    open_control_socket()
    open_persistent_comm_sockets(in_control_thread=False)
    prep_sock_notify_pipe()
    control_handler_thread: Thread = Thread(
        target=control_handler_loop, daemon=True
    )
    control_handler_thread.start()
    PrivleapdGlobal.sdnotify_object.notify("READY=1")
    PrivleapdGlobal.sdnotify_object.notify("STATUS=Fully started")
    if PrivleapdGlobal.test_mode:
        Path("/tmp/privleapd-ready-for-test").touch()
    main_loop()


if __name__ == "__main__":
    main()
