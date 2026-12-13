#!/usr/bin/python3 -Bsu

## Copyright (C) 2025 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## duplicate-code is triggered by generic_error and unexpected_error_msg.
## These access incompatible variants of cleanup_and_exit and therefore
## can't be easily shared.
# pylint: disable=broad-exception-caught,duplicate-code

"""leaprun.py - privleap client for running actions."""

import sys
import select
import os
import pwd
import signal
import time
from pathlib import Path
from typing import cast, Union, NoReturn
from types import FrameType

from .privleap import (
    PrivleapCommClientAccessCheckMsg,
    PrivleapCommClientSignalMsg,
    PrivleapCommClientStdinEndMsg,
    PrivleapCommClientStdinMsg,
    PrivleapCommClientTerminateMsg,
    PrivleapCommon,
    PrivleapCommServerAccessCheckResultsEndMsg,
    PrivleapCommServerAuthorizedMsg,
    PrivleapCommServerResultExitcodeMsg,
    PrivleapCommServerResultStderrMsg,
    PrivleapCommServerResultStdoutMsg,
    PrivleapCommServerStdinFreeMsg,
    PrivleapCommServerStdinFullMsg,
    PrivleapCommServerTriggerErrorMsg,
    PrivleapCommServerTriggerMsg,
    PrivleapCommServerUnauthorizedMsg,
    PrivleapMsg,
    PrivleapSession,
    PrivleapValidateType,
)

Buffer = Union[bytes, bytearray, memoryview]


# pylint: disable=too-few-public-methods
class LeaprunGlobal:
    """
    Global variables for leaprun.
    """

    signal_name_list: list[str] = []
    check_mode: bool = False
    test_mode: bool = False
    output_msg: (
        PrivleapCommClientSignalMsg | PrivleapCommClientAccessCheckMsg | None
    ) = None
    in_response_handler: bool = False
    terminate_session: bool = False
    user_uid: int = os.geteuid()
    comm_session: PrivleapSession | None = None


def cleanup_and_exit(exit_code: int) -> NoReturn:
    """
    Ensures any active session is closed, then exits.
    """

    if LeaprunGlobal.comm_session is not None:
        LeaprunGlobal.comm_session.close_session()
    if sys.stdin is not None:
        os.set_blocking(sys.stdin.fileno(), True)
    sys.exit(exit_code)


def print_auth_notice(
    auth_signal_list: list[str], unauth_signal_list: list[str]
) -> None:
    """
    Prints information about which actions the user is and is not authorized
    to execute.
    """

    calling_account = f"'{pwd.getpwuid(LeaprunGlobal.user_uid).pw_name}' ({LeaprunGlobal.user_uid})"

    for signal_name in auth_signal_list:
        print(
            f"Account {calling_account} is authorized to run action "
            + f"{repr(signal_name)}."
        )
    for signal_name in unauth_signal_list:
        print(
            f"ERROR: Account {calling_account} is unauthorized to run action "
            + f"{repr(signal_name)}.",
            file=sys.stderr,
        )


def print_usage() -> NoReturn:
    """
    Prints usage information.
    """

    print(
        """\
leaprun [-c|--check] [--user-override=USER [--user-override-fakeroot-only]] \\
    [--] <action_name1> [<action_name2> ...]

    -c, --check: Check if the current user is authorized to run an action.
    --user-override=USER: Explicitly choose the user leaprun will attempt to
        act as.
    --user-override-fakeroot-only: Causes a --user-override argument to be
        ignored unless the FAKEROOTKEY environment variable is set.
    --: End of options.
    action_name1: The name of the action leaprun should handle. leaprun will
        send a signal to trigger the named action (or will ask privleapd to
        check if the user can trigger the action). If using -c or --check, up
        to 63 action names can be passed to check them all at once."""
    )
    cleanup_and_exit(1)


def generic_error(error_msg: str) -> NoReturn:
    """
    Prints an error, then cleans up and exits.
    """

    print(f"ERROR: {error_msg}", file=sys.stderr)
    cleanup_and_exit(1)


def unexpected_msg_error(comm_msg: PrivleapMsg) -> NoReturn:
    """
    Alerts about an unexpected message type being received from the server.
    """

    print(
        "ERROR: privleapd returned an unexpected message as follows:",
        file=sys.stderr,
    )
    print(comm_msg.serialize(), file=sys.stderr)
    cleanup_and_exit(1)


def create_output_msg() -> None:
    """
    Creates an output message from a signal name.
    """

    for signal_name in LeaprunGlobal.signal_name_list:
        if not PrivleapCommon.validate_id(
            signal_name, PrivleapValidateType.SIGNAL_NAME
        ):
            generic_error(f"Signal name {repr(signal_name)} is invalid!")

    ## TODO: Consider refactoring to remove skip_signal_name_validate.
    if LeaprunGlobal.check_mode:
        LeaprunGlobal.output_msg = PrivleapCommClientAccessCheckMsg(
            LeaprunGlobal.signal_name_list, skip_signal_name_validate=True
        )
    else:
        LeaprunGlobal.output_msg = PrivleapCommClientSignalMsg(
            LeaprunGlobal.signal_name_list[0],
            skip_signal_name_validate=True,
        )


def wait_for_comm_socket() -> None:
    """
    Waits for up to 5 seconds for the comm socket to become available.
    """

    ## Note: We use polling to detect the socket. See the comment in
    ## leapctl.py in function `wait_for_control_socket()` for rationale.

    target_path: Path = Path(
        PrivleapCommon.comm_dir, str(LeaprunGlobal.user_uid)
    )
    for _ in range(50):
        if target_path.is_socket():
            return
        time.sleep(0.1)


def start_comm_session() -> None:
    """
    Starts a comm session with the server.
    """

    try:
        ## Yes, we are explicitly stating the user's UID here. This is not to
        ## identify ourselves to the server, but rather to open the right
        ## socket. privleapd provides a different socket for each user, and sets
        ## each socket's permissions to only allow a user to open the socket
        ## assigned to them. The only socket we can connect to is the one
        ## matching our UID. This authenticates us as a side-effect, but the
        ## authentication is not dependent on us telling the truth, so there
        ## isn't a vulnerability here.
        LeaprunGlobal.comm_session = PrivleapSession(LeaprunGlobal.user_uid)
    except Exception:
        generic_error("Could not connect to privleapd!")

    if LeaprunGlobal.test_mode:
        ## Insert a bit of delay before sending messages, to allow the test
        ## suite to win race conditions reliably.
        time.sleep(0.01)


def send_output_msg() -> None:
    """
    Sends a signal or access check request to the server using the open comm
    session.
    """

    assert LeaprunGlobal.comm_session is not None
    assert LeaprunGlobal.output_msg is not None
    try:
        LeaprunGlobal.comm_session.send_msg(LeaprunGlobal.output_msg)
    except Exception:
        if LeaprunGlobal.check_mode:
            generic_error(
                "Could not query privleapd for authorization to run actions "
                f"{", ".join([repr(x) for x in LeaprunGlobal.signal_name_list])}!"
            )
        else:
            generic_error(
                "Could not request privleapd to run action "
                f"{repr(LeaprunGlobal.signal_name_list[0])}!"
            )


def check_terminate_session() -> None:
    """
    Checks if the user has attempted to terminate the session, and instructs
    the server to terminate the running action if so.
    """

    if LeaprunGlobal.terminate_session:
        try:
            assert LeaprunGlobal.comm_session is not None
            LeaprunGlobal.comm_session.send_msg(
                PrivleapCommClientTerminateMsg()
            )
            ## TODO: Why was 130 chosen as an exit code constant here? Is this
            ## relied upon by anything else? This should be documented.
            cleanup_and_exit(130)
        except Exception:
            generic_error("Could not send terminate message to privleapd!")


def send_stdin_end() -> None:
    """
    Attempts to send an STDIN_END message to the server.
    """

    assert LeaprunGlobal.comm_session is not None

    try:
        LeaprunGlobal.comm_session.send_msg(PrivleapCommClientStdinEndMsg())
    except Exception:
        generic_error("Could not send STDIN_END message to privleapd!")


## Splitting this up would reduce readability.
# pylint: disable=too-many-branches, too-many-statements
def monitor_action_ipc() -> NoReturn:
    """
    Does stdio streaming and response handling for the action.
    """

    ## This variable changes the behavior of the signal handler so that we
    ## send a 'TERMINATE' message if the user interrupts an action run with
    ## Ctrl+C.
    LeaprunGlobal.in_response_handler = True

    assert LeaprunGlobal.comm_session is not None
    assert LeaprunGlobal.comm_session.backend_socket is not None

    processing_trigger: bool = False
    unauth_signal_list: list[str] = []
    auth_signal_list: list[str] = []
    stdin_buf: bytes = b""
    socket_fileno: int = LeaprunGlobal.comm_session.backend_socket.fileno()
    stdin_fileno: int | None = (
        sys.stdin.fileno() if sys.stdin is not None else None
    )
    stdin_blocked: bool = False
    stdin_end_sent: bool = False

    if stdin_fileno is not None:
        os.set_blocking(stdin_fileno, False)

    epoll_obj: select.epoll = select.epoll()
    epoll_obj.register(socket_fileno, select.EPOLLIN)

    while True:
        check_terminate_session()

        ready_stream_list: list[int] = [x[0] for x in epoll_obj.poll(0.1)]

        finish_loop: bool = False
        comm_msg: PrivleapMsg | None = None
        if socket_fileno in ready_stream_list:
            try:
                comm_msg = LeaprunGlobal.comm_session.get_msg()
                finish_loop = True
            except Exception:
                if processing_trigger:
                    generic_error(
                        "Action triggered, but privleapd closed the "
                        "connection before sending all output!"
                    )
                else:
                    generic_error(
                        "privleapd didn't return a valid message sequence!"
                    )

        if stdin_fileno in ready_stream_list and stdin_buf == b"":
            ## We don't need to check if processing_trigger is True, because
            ## stdin_fileno is only registered with epoll_obj when
            ## processing_trigger is first set to True.
            assert stdin_fileno is not None
            try:
                ## Note that we intentionally do not buffer stdin here. Blocks
                ## are be sent in their entirety to privleapd as they are
                ## received.
                stdin_buf = sys.stdin.buffer.read(1024)
                if stdin_buf == b"":
                    ## stdin closed or EOF received from tty.
                    if not stdin_blocked and not stdin_end_sent:
                        epoll_obj.unregister(stdin_fileno)
                    send_stdin_end()
                    stdin_end_sent = True
                else:
                    finish_loop = True
            except OSError:
                ## stdin closed?
                if not stdin_blocked and not stdin_end_sent:
                    epoll_obj.unregister(stdin_fileno)
                send_stdin_end()
                stdin_end_sent = True

        if stdin_buf != b"":
            finish_loop = True

        if not finish_loop:
            continue

        if comm_msg is not None:
            if isinstance(comm_msg, PrivleapCommServerUnauthorizedMsg):
                if len(unauth_signal_list) > 0:
                    generic_error(
                        "privleapd returned two 'UNAUTHORIZED' messages in the "
                        + "same session!"
                    )
                if processing_trigger:
                    generic_error(
                        "privleapd returned an 'UNAUTHORIZED' message after "
                        + "having sent a 'TRIGGER' message!"
                    )
                unauth_signal_list = comm_msg.signal_name_list
                if not LeaprunGlobal.check_mode:
                    ## When not running in check mode, UNAUTHORIZED is the
                    ## last message the server will send.
                    print_auth_notice(auth_signal_list, unauth_signal_list)
                    cleanup_and_exit(1)

            elif isinstance(comm_msg, PrivleapCommServerAuthorizedMsg):
                if not LeaprunGlobal.check_mode:
                    generic_error(
                        "privleapd returned an 'AUTHORIZED' message when leaprun "
                        + "was not in check mode!"
                    )
                ## We don't need to check if processing_trigger is True, because we
                ## reject a 'TRIGGER' message sent when in check mode.
                if len(auth_signal_list) != 0:
                    generic_error(
                        "privleapd returned two 'AUTHORIZED' messages in the "
                        + "same session!"
                    )
                auth_signal_list = comm_msg.signal_name_list

            elif isinstance(
                comm_msg, PrivleapCommServerAccessCheckResultsEndMsg
            ):
                if not LeaprunGlobal.check_mode:
                    generic_error(
                        "privleapd returned an 'ACCESS_CHECK_RESULTS_END' "
                        + "message when leaprun was not in check mode!"
                    )
                if len(unauth_signal_list) == 0 and len(auth_signal_list) == 0:
                    generic_error(
                        "privleapd returned an 'ACCESS_CHECK_RESULTS_END' "
                        + "message before sending an 'AUTHORIZED' or "
                        + "'UNAUTHORIZED' message!"
                    )
                print_auth_notice(auth_signal_list, unauth_signal_list)
                if len(unauth_signal_list) == 0:
                    cleanup_and_exit(0)
                cleanup_and_exit(1)

            elif isinstance(comm_msg, PrivleapCommServerTriggerErrorMsg):
                if LeaprunGlobal.check_mode:
                    generic_error(
                        "privleapd returned a 'TRIGGER_ERROR' message when "
                        + "leaprun was in check mode!"
                    )
                generic_error(
                    "An error was encountered launching action "
                    f"{repr(LeaprunGlobal.signal_name_list[0])}."
                )

            elif isinstance(comm_msg, PrivleapCommServerTriggerMsg):
                if processing_trigger:
                    generic_error(
                        "privleapd returned two 'TRIGGER' messages in the same "
                        + "session!"
                    )
                if LeaprunGlobal.check_mode:
                    generic_error(
                        "privleapd returned a 'TRIGGER' message when leaprun was "
                        + "in check mode!"
                    )
                processing_trigger = True
                ## Only now can we accept stdin and start streaming it to the
                ## server.
                if stdin_fileno is not None:
                    ## It's not possible for stdin to be blocked yet as we
                    ## haven't sent any stdin to the server, so we can skip
                    ## checking stdin_blocked and stdin_end_sent here.
                    try:
                        epoll_obj.register(stdin_fileno, select.EPOLLIN)
                    except Exception:
                        ## stdin might be closed or provided by /dev/null.
                        send_stdin_end()
                        stdin_end_sent = True
                else:
                    send_stdin_end()

            elif isinstance(comm_msg, PrivleapCommServerResultStdoutMsg):
                if not processing_trigger:
                    generic_error(
                        "privleapd returned a 'RESULT_STDOUT' message before a "
                        + "'TRIGGER' message!"
                    )
                _ = sys.stdout.buffer.write(
                    cast(Buffer, comm_msg.stdout_bytes)
                )

            elif isinstance(comm_msg, PrivleapCommServerResultStderrMsg):
                if not processing_trigger:
                    generic_error(
                        "privleapd returned a 'RESULT_STDERR' message before a "
                        + "'TRIGGER' message!"
                    )
                _ = sys.stderr.buffer.write(
                    cast(Buffer, comm_msg.stderr_bytes)
                )

            elif isinstance(comm_msg, PrivleapCommServerResultExitcodeMsg):
                if not processing_trigger:
                    generic_error(
                        "privleapd returned a 'RESULT_EXITCODE' message before a "
                        + "'TRIGGER' message!"
                    )
                cleanup_and_exit(comm_msg.exit_code)

            elif isinstance(comm_msg, PrivleapCommServerStdinFullMsg):
                if not processing_trigger:
                    generic_error(
                        "privleapd returned an 'STDIN_FULL' message before a "
                        + "'TRIGGER' message!"
                    )
                if not stdin_blocked and not stdin_end_sent:
                    assert stdin_fileno is not None
                    epoll_obj.unregister(stdin_fileno)
                stdin_blocked = True

            elif isinstance(comm_msg, PrivleapCommServerStdinFreeMsg):
                if not processing_trigger:
                    generic_error(
                        "privleapd returned an 'STDIN_FREE' message before a "
                        + "'TRIGGER' message!"
                    )
                stdin_blocked = False
                if not stdin_blocked and not stdin_end_sent:
                    assert stdin_fileno is not None
                    try:
                        epoll_obj.register(stdin_fileno, select.EPOLLIN)
                    except Exception:
                        send_stdin_end()
                        stdin_end_sent = True

            else:
                unexpected_msg_error(comm_msg)

        if processing_trigger and stdin_buf != b"" and not stdin_blocked:
            try:
                LeaprunGlobal.comm_session.send_msg(
                    PrivleapCommClientStdinMsg(stdin_buf)
                )
                stdin_buf = b""
            except Exception:
                generic_error("Could not send stdin block to privleapd!")


# pylint: disable=unused-argument
def signal_handler(sig: int, frame: FrameType | None) -> None:
    """
    SIGINT / SIGTERM handler for aborting an operation.
    """

    if LeaprunGlobal.in_response_handler:
        LeaprunGlobal.terminate_session = True
    else:
        if sys.stdin is not None:
            os.set_blocking(sys.stdin.fileno(), True)
        sys.exit(128)


def main() -> NoReturn:
    """
    Main function.
    """

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    end_of_options = False
    override_user_info: pwd.struct_passwd | None = None
    override_user_fakeroot_only: bool = False

    for arg in sys.argv[1:]:
        if arg in ("-c", "--check") and not end_of_options:
            LeaprunGlobal.check_mode = True
        elif arg.startswith("--user-override=") and not end_of_options:
            override_user_str: str = arg.split("=", maxsplit=1)[1]
            override_user_info = PrivleapCommon.normalize_user_id(
                override_user_str
            )
            if override_user_info is None:
                generic_error(
                    f"Account {repr(override_user_str)} does not exist!"
                )
        elif arg == "--user-override-fakeroot-only" and not end_of_options:
            override_user_fakeroot_only = True
        elif arg == "--test" and not end_of_options:
            LeaprunGlobal.test_mode = True
        elif (arg == "--") and not end_of_options:
            end_of_options = True
        else:
            LeaprunGlobal.signal_name_list.append(arg)

    if not 1 <= len(LeaprunGlobal.signal_name_list) <= 63:
        print_usage()
    if (
        len(LeaprunGlobal.signal_name_list) > 1
        and not LeaprunGlobal.check_mode
    ):
        print_usage()

    if override_user_info is None and override_user_fakeroot_only:
        generic_error(
            "'--user-override-fakeroot-only' is not legal without "
            + "'--user-override=USER'!"
        )

    if override_user_info is not None and (
        not override_user_fakeroot_only
        or os.environ.get("FAKEROOTKEY", None) is not None
    ):
        LeaprunGlobal.user_uid = override_user_info.pw_uid

    create_output_msg()
    wait_for_comm_socket()
    start_comm_session()
    send_output_msg()
    monitor_action_ipc()


if __name__ == "__main__":
    main()
