#!/usr/bin/python3 -Bsu

## Copyright (C) 2025 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught,global-statement,too-many-lines

"""
run_test.py - Tests for privleap. This is implemented as an entire program as
unit testing would not exercise the code sufficiently. This runs through a wide
variety of real-world-like tests to ensure all components of privleap behave
as expected. This should be run using an autopkgtest.

WARNING: Do not run these tests directly, they will damage the system they are
run on! Use run_autopkgtest instead to run them in an temporary, isolated
environment.
"""

import os
import sys
import logging
import subprocess
import shutil
import socket
import time
import signal
import select
import termios
import pwd
import pty
from threading import Thread
import re
from pathlib import Path
from typing import NoReturn, Tuple, IO, Any
from collections.abc import Callable

from privleap.privleap import (
    PrivleapCommClientAccessCheckMsg,
    PrivleapCommClientSignalMsg,
    PrivleapCommClientStdinEndMsg,
    PrivleapCommClientStdinMsg,
    PrivleapCommClientTerminateMsg,
    PrivleapCommServerAccessCheckResultsEndMsg,
    PrivleapCommServerAuthorizedMsg,
    PrivleapCommServerResultExitcodeMsg,
    PrivleapCommServerResultStderrMsg,
    PrivleapCommServerResultStdoutMsg,
    PrivleapCommServerTriggerMsg,
    PrivleapCommServerTriggerErrorMsg,
    PrivleapCommServerUnauthorizedMsg,
    PrivleapControlClientCreateMsg,
    PrivleapControlClientDestroyMsg,
    PrivleapControlClientReloadMsg,
    PrivleapControlServerControlErrorMsg,
    PrivleapControlServerExistsMsg,
    PrivleapControlServerExpectedDisallowedUserMsg,
    PrivleapControlServerNouserMsg,
    PrivleapControlServerOkMsg,
    PrivleapControlServerPersistentUserMsg,
    PrivleapMsg,
    PrivleapSession,
    PrivleapSocket,
    PrivleapSocketType,
)

from .run_test_util import (
    assert_command_result,
    compare_privleapd_stderr,
    discard_privleapd_stderr,
    erase_old_privleap_config,
    ensure_running_as_root,
    PlTestData,
    PlTestGlobal,
    setup_test_account,
    socket_send_raw_bytes,
    start_privleapd_subprocess,
    stop_privleapd_subprocess,
    write_privleap_test_config,
    use_setpriv_maybe,
)

leapctl_asserts_passed: int = 0
leapctl_asserts_failed: int = 0
leaprun_asserts_passed: int = 0
leaprun_asserts_failed: int = 0
privleapd_asserts_passed: int = 0
privleapd_asserts_failed: int = 0


def test_if_path_exists(path_str: str) -> bool:
    """
    Tests to see if a path exists.
    """

    path: Path = Path(path_str)
    if path.exists():
        return True
    return False


def test_if_path_not_exists(path_str: str) -> bool:
    """
    Tests to see if a path does not exist.
    """

    path: Path = Path(path_str)
    if not path.exists():
        return True
    return False


def make_blocker_socket(path_str: str) -> bool:
    """
    Creates a dangling socket for blocking connections.
    """

    try:
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(path_str)
        sock.listen(1)
        sock.close()
    except Exception:
        return False
    return True


def try_remove_file(path_str: str) -> bool:
    """
    Tries to remove a file, returning a boolean indicating if the attempt was
    successful or not.
    """

    try:
        os.unlink(path_str)
    except Exception:
        return False
    return True


def try_create_dir(path_str: str) -> bool:
    """
    Tries to create a directory, returning a boolean indicating if the attempt
    was successful or not.
    """

    try:
        os.mkdir(path_str)
    except Exception:
        return False
    return True


def try_remove_dir(path_str: str) -> bool:
    """
    Tries to remove a directory, returning a boolean indicating if the attempt
    was successful or not.
    """

    try:
        os.rmdir(path_str)
    except Exception:
        return False
    return True


def init_fake_server_dirs() -> None:
    """
    Initializes directories used by privleapd, so a fake server can run.
    """

    if PlTestGlobal.privleap_state_dir.exists():
        shutil.rmtree(PlTestGlobal.privleap_state_dir)
    PlTestGlobal.privleap_state_comm_dir.mkdir(parents=True)
    PlTestGlobal.privleap_state_dir.chmod(0o755)
    PlTestGlobal.privleap_state_comm_dir.chmod(0o755)


def wait_and_get_session(listen_socket: PrivleapSocket) -> PrivleapSession:
    """
    Waits for a session to be get-able, then gets it.
    """

    with select.epoll() as epoll_obj:
        assert listen_socket.backend_socket is not None
        epoll_obj.register(
            listen_socket.backend_socket.fileno(), select.EPOLLIN
        )
        epoll_obj.poll()
        return listen_socket.get_session()


# pylint: disable=too-many-arguments, too-many-positional-arguments
def leapctl_assert_command(
    command_data: list[str],
    exit_code: int,
    setpriv_user: str | None = None,
    setpriv_group: str | None = None,
    stdout_data: bytes = b"",
    stderr_data: bytes = b"",
) -> None:
    """
    Runs a command for leapctl tests, testing the output against expected values
    and recording the result as a passed or failed assertion.
    """

    global leapctl_asserts_passed
    global leapctl_asserts_failed
    if assert_command_result(
        command_data,
        exit_code,
        setpriv_user,
        setpriv_group,
        stdout_data,
        stderr_data,
    ):
        logging.info("Assert passed: %s", command_data)
        leapctl_asserts_passed += 1
    else:
        logging.error("Assert failed: %s", command_data)
        leapctl_asserts_failed += 1
        PlTestGlobal.all_asserts_passed = False


def leapctl_assert_function(
    target_function: Callable[[str], bool], func_arg: str, assert_name: str
) -> None:
    """
    Runs a function that returns a boolean, passing the given string argument.
    Records the result as a passed or failed assertion.
    """

    global leapctl_asserts_passed
    global leapctl_asserts_failed
    if target_function(func_arg):
        logging.info("Assert passed: %s", assert_name)
        leapctl_asserts_passed += 1
    else:
        logging.error("Assert failed: %s", assert_name)
        leapctl_asserts_failed += 1
        PlTestGlobal.all_asserts_passed = False


def leapctl_create_deleteme_user(bogus: str) -> bool:
    """
    Creates a user account for testing deleting a comm socket for a user that
    doesn't exist anymore.
    """

    if bogus != "":
        return False
    try:
        subprocess.run(["useradd", "-m", "deleteme"], check=True)
    except Exception:
        return False
    return True


def leapctl_delete_deleteme_user(bogus: str) -> bool:
    """
    Deletes a user account for testing deleting a comm socket for a user that
    doesn't exist anymore.
    """

    if bogus != "":
        return False
    try:
        subprocess.run(["deluser", "deleteme"], check=True)
    except Exception:
        return False
    return True


def leapctl_server_error_test(bogus: str) -> bool:
    """
    Tests leapctl against a fake server that always errors out regardless of
    the requested action.
    """

    if bogus != "":
        return False
    init_fake_server_dirs()
    control_socket: PrivleapSocket = PrivleapSocket(PrivleapSocketType.CONTROL)
    with subprocess.Popen(
        ["leapctl", "--create", "privleaptestone"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leapctl_proc:
        control_session = wait_and_get_session(control_socket)
        control_session.get_msg()
        control_session.send_msg(PrivleapControlServerControlErrorMsg())
        control_session.close_session()
        control_socket.close()
        os.unlink(Path(PlTestGlobal.privleap_state_dir, "control"))
        leapctl_result: Tuple[bytes, bytes] = leapctl_proc.communicate()
        if leapctl_result[1] == PlTestData.privleaptestone_create_error:
            return True
    return False


def leapctl_server_cutoff_test(bogus: str) -> bool:
    """
    Tests leapctl against a fake server that always immediately disconnects any
    incoming connection.
    """

    if bogus != "":
        return False
    init_fake_server_dirs()
    control_socket: PrivleapSocket = PrivleapSocket(PrivleapSocketType.CONTROL)
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for _ in range(5):
        with subprocess.Popen(
            ["leapctl", "--create", "privleaptestone"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as leapctl_proc:
            control_session = wait_and_get_session(control_socket)
            time.sleep(1)
            control_session.close_session()
            leapctl_result: Tuple[bytes, bytes] = leapctl_proc.communicate()
            if leapctl_result[1] == PlTestData.privleapd_invalid_response:
                control_socket.close()
                os.unlink(Path(PlTestGlobal.privleap_state_dir, "control"))
                return True
    return False


# pylint: disable=too-many-statements
def run_leapctl_tests() -> None:
    """
    Runs all tests on the leapctl executable.
    """

    apt_uid_str: str = str(pwd.getpwnam("_apt").pw_uid)
    privleaptestone_uid_str: str = str(pwd.getpwnam("privleaptestone").pw_uid)

    ## ---
    start_privleapd_subprocess([])
    leapctl_assert_command(
        ["leapctl", "--create", "nonexistent"],
        exit_code=2,
        stderr_data=PlTestData.specified_user_missing,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", "nonexistent"],
        exit_code=0,
        stdout_data=PlTestData.nonexistent_socket_missing,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", "12345"],
        exit_code=0,
        stdout_data=PlTestData.onetwothreefourfive_socket_missing,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "_apt"],
        exit_code=0,
        stdout_data=PlTestData.apt_socket_created,
    )
    leapctl_assert_function(
        test_if_path_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                apt_uid_str,
            )
        ),
        "Ensure _apt socket exists",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", "_apt"],
        exit_code=0,
        stdout_data=PlTestData.apt_socket_destroyed,
    )
    leapctl_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                apt_uid_str,
            )
        ),
        "Ensure _apt socket does not exist",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", apt_uid_str],
        exit_code=0,
        stdout_data=PlTestData.apt_socket_created,
    )
    leapctl_assert_function(
        test_if_path_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                apt_uid_str,
            )
        ),
        "Ensure _apt socket exists",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", apt_uid_str],
        exit_code=0,
        stdout_data=PlTestData.apt_socket_destroyed,
    )
    leapctl_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                apt_uid_str,
            )
        ),
        "Ensure _apt socket does not exist",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    leapctl_assert_function(
        test_if_path_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestone_uid_str,
            )
        ),
        "Ensure test user socket exists",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_destroyed,
    )
    leapctl_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestone_uid_str,
            )
        ),
        "Ensure test user socket does not exist",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_missing,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", privleaptestone_uid_str],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_missing,
    )
    ## ---
    leapctl_assert_command(
        [
            "leapctl",
            "--create",
            "privleaptestone",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.privleapd_connection_failed,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    leapctl_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_exists,
    )
    leapctl_assert_command(
        ["leapctl", "--create", privleaptestone_uid_str],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_exists,
    )
    ## ---
    leapctl_assert_function(
        make_blocker_socket,
        str(Path(PlTestGlobal.privleap_state_dir, "comm", "0")),
        "Create blocker socket for account 'root'",
    )
    leapctl_assert_command(
        ["leapctl", "--create", "root"],
        exit_code=1,
        stderr_data=PlTestData.root_create_error,
    )
    leapctl_assert_command(
        ["leapctl", "--create", "0"],
        exit_code=1,
        stderr_data=PlTestData.root_create_error,
    )
    leapctl_assert_function(
        try_remove_file,
        str(Path(PlTestGlobal.privleap_state_dir, "comm", "0")),
        "Remove blocker socket for account 'root'",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_created,
    )
    leapctl_assert_command(
        ["leapctl", "--destroy", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_destroyed,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "1"],
        exit_code=0,
        stdout_data=PlTestData.daemon_socket_created,
    )
    leapctl_assert_command(
        ["leapctl", "--destroy", "1"],
        exit_code=0,
        stdout_data=PlTestData.daemon_socket_destroyed,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_created,
    )
    leapctl_assert_function(
        try_remove_file,
        str(Path(PlTestGlobal.privleap_state_dir, "comm", "0")),
        "Remove active socket for account root",
    )
    leapctl_assert_command(
        ["leapctl", "--destroy", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_destroyed,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--destroy", "sys"],
        exit_code=0,
        stdout_data=PlTestData.cannot_destroy_persistent_sys_socket,
    )
    ## ---
    leapctl_assert_function(
        leapctl_create_deleteme_user,
        "",
        "Create user for deleted user socket destroy test",
    )
    leapctl_assert_command(
        ["leapctl", "--reload"],
        exit_code=0,
        stdout_data=b"privleapd configuration reload successful.\n",
    )
    leapctl_assert_command(
        ["leapctl", "--create", "deleteme"],
        exit_code=0,
        stdout_data=PlTestData.deleteme_socket_created,
    )
    deleteme_uid: int = pwd.getpwnam("deleteme").pw_uid
    deleteme_destroy_stdout: bytes = (
        PlTestData.deleteme_socket_destroyed.replace(
            b"XXX_DELETEME_UID_XXX", bytes(str(deleteme_uid), encoding="utf-8")
        )
    )
    leapctl_assert_function(
        leapctl_delete_deleteme_user,
        "",
        "Delete user for deleted user socket destroy test",
    )
    leapctl_assert_command(
        ["leapctl", "--destroy", "deleteme"],
        exit_code=0,
        stdout_data=PlTestData.deleteme_socket_invisible,
    )
    leapctl_assert_command(
        ["leapctl", "--destroy", str(deleteme_uid)],
        exit_code=0,
        stdout_data=deleteme_destroy_stdout,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "man"],
        exit_code=2,
        stderr_data=PlTestData.man_socket_not_permitted,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "irc"],
        exit_code=0,
        stdout_data=PlTestData.irc_expected_socket_not_permitted,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "news"],
        exit_code=0,
        stdout_data=PlTestData.news_expected_socket_not_permitted,
    )
    ## ---
    leapctl_assert_command(
        ["leapctl", "--create", "privleaptesttwo"],
        exit_code=0,
        stdout_data=PlTestData.privleaptesttwo_socket_created,
    )
    leapctl_assert_command(
        ["leapctl", "--destroy", "privleaptesttwo"],
        exit_code=0,
        stdout_data=PlTestData.privleaptesttwo_socket_destroyed,
    )
    ## ---
    ## TODO: This test looks rather useless, can we remove it without losing
    ## test coverage?
    leapctl_assert_command(
        ["leapctl", "--create", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_created,
    )
    ## ---
    stop_privleapd_subprocess()
    leapctl_assert_function(
        leapctl_server_error_test,
        "",
        "Test leapctl against fake server that always errors out",
    )
    ## ---
    leapctl_assert_function(
        leapctl_server_cutoff_test,
        "",
        "Test leapctl against fake server that always abruptly disconnects",
    )
    ## ---
    leapctl_assert_command(
        ["leapctl"], exit_code=1, stdout_data=PlTestData.leapctl_help
    )
    ## ---

    logging.info(
        "leapctl passed asserts: %s, failed asserts: %s",
        leapctl_asserts_passed,
        leapctl_asserts_failed,
    )


# pylint: disable=too-many-arguments, too-many-positional-arguments
def leaprun_assert_command(
    command_data: list[str],
    exit_code: int,
    setpriv_user: str | None = None,
    setpriv_group: str | None = None,
    stdout_data: bytes = b"",
    stderr_data: bytes = b"",
    filter_func: Callable[[bytes, bool], bytes] | None = None,
) -> None:
    """
    Runs a command for leaprun tests, testing the output against expected values
    and recording the result as a passed or failed assertion.
    """

    global leaprun_asserts_passed
    global leaprun_asserts_failed
    if assert_command_result(
        command_data,
        exit_code,
        setpriv_user,
        setpriv_group,
        stdout_data,
        stderr_data,
        filter_func,
    ):
        logging.info("Assert passed: %s", command_data)
        leaprun_asserts_passed += 1
    else:
        logging.error("Assert failed: %s", command_data)
        leaprun_asserts_failed += 1
        PlTestGlobal.all_asserts_passed = False


def leaprun_assert_function(
    target_function: Callable[[str], bool], func_arg: str, assert_name: str
) -> None:
    """
    Runs a function that returns a boolean, passing the given string argument.
    Records the result as a passed or failed assertion.
    """

    global leaprun_asserts_passed
    global leaprun_asserts_failed
    if target_function(func_arg):
        logging.info("Assert passed: %s", assert_name)
        leaprun_asserts_passed += 1
    else:
        logging.error("Assert failed: %s", assert_name)
        leaprun_asserts_failed += 1
        PlTestGlobal.all_asserts_passed = False


def leaprun_helper_setup_fake_server(user_name: str) -> PrivleapSocket:
    """
    Sets up a fake server environment for leaprun testing. Returns a comm
    socket from the server environment.
    """

    init_fake_server_dirs()
    comm_socket: PrivleapSocket = PrivleapSocket(
        PrivleapSocketType.COMMUNICATION,
        user_id=user_name,
    )
    return comm_socket


def leaprun_helper_teardown_fake_server(
    comm_session: PrivleapSession,
    comm_socket: PrivleapSocket,
    user_name: str,
) -> None:
    """
    Tears down a fake server environment for leaprun testing.
    """

    comm_session.close_session()
    comm_socket.close()
    user_uid: int = pwd.getpwnam(user_name).pw_uid
    os.unlink(
        Path(
            PlTestGlobal.privleap_state_dir,
            "comm",
            str(user_uid),
        )
    )


def leaprun_server_invalid_msg_seq_test(bogus: str) -> bool:
    """
    Tests how leapctl handles an invalid message being returned by the server.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        comm_session.get_msg()
        # pylint: disable=protected-access
        comm_session._PrivleapSession__send_msg(  # type: ignore [attr-defined]
            PrivleapControlServerNouserMsg()
        )
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] == PlTestData.privleapd_invalid_msg_seq:
            return True
    return False


def leaprun_server_late_cutoff_test(bogus: str) -> bool:
    """
    Tests how leapctl handles the server cutting it off after reading a message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        comm_session.get_msg()
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] == PlTestData.privleapd_invalid_msg_seq:
            return True
    return False


def leaprun_server_early_cutoff_exec_test(bogus: str) -> bool:
    """
    Tests how leaprun handles the server cutting it off before it can send a
    TRIGGER message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] == PlTestData.privleapd_run_request_failed:
            return True
    return False


def leaprun_server_early_cutoff_query_test(bogus: str) -> bool:
    """
    Tests how leaprun handles the server cutting it off before it can send an
    ACCESS_CHECK message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "--check",
                "test-act-free",
                "test-act-grouppermit-userrestrict",
                "test-act-grouprestrict-userpermit",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] == PlTestData.privleapd_check_query_failed:
            return True
    return False


## Probably can't be broken up any further.
# pylint: disable=too-many-return-statements
def leaprun_terminate_test(bogus: str) -> bool:
    """
    Tests that leaprun sends a "TERMINATE" message when it receives SIGTERM.
    """

    ret_val: bool = True

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if isinstance(return_msg, PrivleapCommClientSignalMsg):
            if not return_msg.signal_name == "test-act-free":
                logging.error(
                    "Unexpected signal action '%s' from leaprun!",
                    return_msg.signal_name,
                )
                ret_val = False
        else:
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            ret_val = False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        time.sleep(0.1)
        leaprun_proc.send_signal(signal.SIGTERM)
        time.sleep(0.2)
        return_msg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientTerminateMsg):
            logging.error("Did not get 'TERMINATE' message from leaprun!")
            ret_val = False
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[0] != b"":
            logging.error(
                "leaprun stdout stream is not empty! Contents: '%s'",
                leaprun_result[0],
            )
            ret_val = False
        if leaprun_result[1] != b"":
            logging.error(
                "leaprun stderr stream is not empty! Contents: '%s'",
                leaprun_result[1],
            )
            ret_val = False
    return ret_val


def leaprun_midaction_cutoff_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to a server cutoff after receiving a 'TRIGGER'
    message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        time.sleep(0.1)
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != PlTestData.privleapd_midaction_cutoff:
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_multi_unauthorized_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving multiple 'UNAUTHORIZED' messages
    in the same session.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "--check",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientAccessCheckMsg):
            logging.error(
                "Did not get an 'ACCESS_CHECK' message from leaprun!"
            )
            return False
        if len(return_msg.signal_name_list) > 1:
            logging.error("Too many items in access check signal name list!")
            return False
        if return_msg.signal_name_list[0] != "test-act-free":
            logging.error(
                "Unexpected access check action '%s' from leaprun!",
                return_msg.signal_name_list[0],
            )
            return False
        comm_session.send_msg(
            PrivleapCommServerUnauthorizedMsg(["test-act-free"])
        )
        comm_session.send_msg(
            PrivleapCommServerUnauthorizedMsg(["test-act-free"])
        )
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != PlTestData.privleapd_multi_unauthorized:
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_unauth_after_trigger_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving an 'UNAUTHORIZED' message after a
    'TRIGGER' message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        comm_session.send_msg(
            PrivleapCommServerUnauthorizedMsg(["test-act-free"])
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        ## Must be done after communicate() so that the client can send
        ## STDIN_END after receiving TRIGGER.
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        if leaprun_result[1] != PlTestData.privleapd_unauth_after_trigger:
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_auth_during_exec_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving an 'AUTHORIZED' message when it
    expected a 'TRIGGER' message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(
            PrivleapCommServerAuthorizedMsg(["test-act-free"])
        )
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != PlTestData.privleapd_auth_during_exec:
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_multi_authorized_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving multiple 'AUTHORIZED' messages
    in the same session.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "--check",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientAccessCheckMsg):
            logging.error(
                "Did not get an 'ACCESS_CHECK' message from leaprun!"
            )
            return False
        if len(return_msg.signal_name_list) > 1:
            logging.error("Too many items in access check signal name list!")
            return False
        if return_msg.signal_name_list[0] != "test-act-free":
            logging.error(
                "Unexpected access check action '%s' from leaprun!",
                return_msg.signal_name_list[0],
            )
            return False
        comm_session.send_msg(
            PrivleapCommServerAuthorizedMsg(["test-act-free"])
        )
        comm_session.send_msg(
            PrivleapCommServerAuthorizedMsg(["test-act-free"])
        )
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != PlTestData.privleapd_multi_authorized:
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_access_check_end_during_exec_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving an 'ACCESS_CHECK_RESULTS_END'
    message when it expected a 'TRIGGER' message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerAccessCheckResultsEndMsg())
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != (
            PlTestData.privleapd_unexpected_access_check_end
        ):
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_access_check_end_before_results_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving an 'ACCESS_CHECK_RESULTS_END'
    message before receiving an 'AUTHORIZED' or 'UNAUTHORIZED' message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "--check",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientAccessCheckMsg):
            logging.error(
                "Did not get an 'ACCESS_CHECK' message from leaprun!"
            )
            return False
        if len(return_msg.signal_name_list) > 1:
            logging.error("Too many items in access check signal name list!")
            return False
        if return_msg.signal_name_list[0] != "test-act-free":
            logging.error(
                "Unexpected access check action '%s' from leaprun!",
                return_msg.signal_name_list[0],
            )
            return False
        comm_session.send_msg(PrivleapCommServerAccessCheckResultsEndMsg())
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != (
            PlTestData.privleapd_access_check_end_before_results
        ):
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_trigger_error_during_check_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving a 'TRIGGER_ERROR' message in check
    mode.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "--check",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientAccessCheckMsg):
            logging.error(
                "Did not get an 'ACCESS_CHECK' message from leaprun!"
            )
            return False
        if len(return_msg.signal_name_list) > 1:
            logging.error("Too many items in access check signal name list!")
            return False
        if return_msg.signal_name_list[0] != "test-act-free":
            logging.error(
                "Unexpected access check action '%s' from leaprun!",
                return_msg.signal_name_list[0],
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerErrorMsg())
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != (
            PlTestData.privleapd_trigger_error_during_check
        ):
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_trigger_error_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving a 'TRIGGER_ERROR' message when
    trying to run an action.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerErrorMsg())
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != (PlTestData.privleapd_trigger_error):
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_multi_trigger_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving multiple 'TRIGGER' messages.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        ## Must be done after communicate() so that the client can send
        ## STDIN_END after receiving TRIGGER.
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        if leaprun_result[1] != PlTestData.privleapd_multi_trigger:
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_trigger_during_check_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving a 'TRIGGER' message in check mode.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "--check",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientAccessCheckMsg):
            logging.error(
                "Did not get an 'ACCESS_CHECK' message from leaprun!"
            )
            return False
        if len(return_msg.signal_name_list) > 1:
            logging.error("Too many items in access check signal name list!")
            return False
        if return_msg.signal_name_list[0] != "test-act-free":
            logging.error(
                "Unexpected access check action '%s' from leaprun!",
                return_msg.signal_name_list[0],
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != PlTestData.privleapd_trigger_during_check:
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_result_stdout_before_trigger_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving a 'RESULT_STDOUT' message before
    receiving a 'TRIGGER' message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerResultStdoutMsg(b"abc"))
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != (
            PlTestData.privleapd_result_stdout_before_trigger
        ):
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_result_stderr_before_trigger_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving a 'RESULT_STDERR' message before
    receiving a 'TRIGGER' message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerResultStderrMsg(b"abc"))
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != (
            PlTestData.privleapd_result_stderr_before_trigger
        ):
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_result_exitcode_before_trigger_test(bogus: str) -> bool:
    """
    Tests how leaprun responds to receiving a 'RESULT_EXITCODE' message before
    receiving a 'TRIGGER' message.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-act-free",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-act-free":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerResultExitcodeMsg(0))
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[1] != (
            PlTestData.privleapd_result_exitcode_before_trigger
        ):
            logging.error(
                "leaprun stderr stream contains unexpected data! '%s'",
                leaprun_result[1],
            )
            return False
    return True


def leaprun_stdin_nonblocking_test(bogus: str) -> bool:
    """
    Tests that leaprun sets its stdin file descriptor as non-blocking while it
    runs, then sets it back to blocking when exiting.
    """

    if bogus != "":
        return False
    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    read_fd: int
    write_fd: int
    read_fd, write_fd = os.pipe()
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-cat-root",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stdin=read_fd,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-cat-root":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        stdin_file: IO[bytes] = os.fdopen(write_fd, "wb")
        stdin_file.write(b"abc\n")
        stdin_file.flush()
        return_msg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientStdinMsg):
            logging.error("Did not get an 'STDIN' message from leaprun!")
            return False
        if not return_msg.stdin_bytes == b"abc\n":
            logging.error("Incorrect 'STDIN' message from leaprun!")
            return False
        if os.get_blocking(read_fd):
            logging.error(
                "leaprun did not set its stdin to non-blocking mode!"
            )
            return False
        comm_session.send_msg(PrivleapCommServerResultExitcodeMsg(0))
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        if leaprun_proc.wait() != 0:
            logging.error("leaprun errored out during shutdown!")
            return False
        if not os.get_blocking(read_fd):
            logging.error(
                "leaprun did not set its stdin to blocking during exit!"
            )
            return False
    return True


def leaprun_stdin_end_test(mode: str) -> bool:
    """
    Tests that leaprun sends an STDIN_DONE message after receiving a TRIGGER
    message when either:

    * stdin is pre-closed, or
    * stdin is /dev/null, or
    * stdin is closed manually.
    """

    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    stdin_mode: Any = None
    if mode == "devnull":
        stdin_mode = subprocess.DEVNULL
    elif mode == "run_and_close":
        stdin_mode = subprocess.PIPE

    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-cat-root",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=stdin_mode,
    ) as leaprun_proc:
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-cat-root":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        if mode == "run_and_close":
            assert leaprun_proc.stdin is not None
            leaprun_proc.stdin.close()
        return_msg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientStdinEndMsg):
            logging.error("Did not get an 'STDIN_END' message from leaprun!")
            return False
        comm_session.send_msg(PrivleapCommServerResultExitcodeMsg(0))
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        if leaprun_proc.wait() != 0:
            logging.error("leaprun errored out during shutdown!")
            return False
    return True


def leaprun_pty_terminator_test(bogus: str) -> bool:
    """
    Test if a Ctrl+D sent to leaprun over a pty is interpreted by leaprun as
    an EOF.
    """

    if bogus != "":
        return False

    master_pty: int
    slave_pty: int
    master_pty, slave_pty = pty.openpty()

    ## Turn off automatic echo.
    pty_attrs: list[Any] = termios.tcgetattr(slave_pty)
    pty_attrs[3] &= ~termios.ECHO
    termios.tcsetattr(slave_pty, termios.TCSANOW, pty_attrs)

    # pylint: disable=consider-using-with
    master_pty_file: IO[bytes] = os.fdopen(master_pty, "r+b", buffering=0)

    comm_socket: PrivleapSocket = leaprun_helper_setup_fake_server(
        "privleaptestone"
    )
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "--test",
                "test-cat-root",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=slave_pty,
        stderr=slave_pty,
        stdin=slave_pty,
    ) as leaprun_proc:
        os.close(slave_pty)
        comm_session: PrivleapSession = wait_and_get_session(comm_socket)
        return_msg: PrivleapMsg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientSignalMsg):
            logging.error("Did not get a 'SIGNAL' message from leaprun!")
            return False
        if not return_msg.signal_name == "test-cat-root":
            logging.error(
                "Unexpected signal action '%s' from leaprun!",
                return_msg.signal_name,
            )
            return False
        comm_session.send_msg(PrivleapCommServerTriggerMsg())
        master_pty_file.write(b"abc\n")
        master_pty_file.flush()
        return_msg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientStdinMsg):
            logging.error("Did not get an 'STDIN' message from leaprun!")
            return False
        if return_msg.stdin_bytes != b"abc\n":
            logging.error("Incorrect 'STDIN' message from leaprun!")
            return False
        comm_session.send_msg(PrivleapCommServerResultStdoutMsg(b"abc\n"))
        read_bytes: bytes = master_pty_file.readline()
        if read_bytes != b"abc\r\n":
            logging.error("leaprun did not print stdout properly!")
            return False
        master_pty_file.write(b"\x04")
        master_pty_file.flush()
        return_msg = comm_session.get_msg()
        if not isinstance(return_msg, PrivleapCommClientStdinEndMsg):
            logging.error("Did not get an 'STDIN_END' message from leaprun!")
            return False
        comm_session.send_msg(PrivleapCommServerResultExitcodeMsg(0))
        leaprun_helper_teardown_fake_server(
            comm_session, comm_socket, "privleaptestone"
        )
        master_pty_file.close()
        if leaprun_proc.wait() != 0:
            logging.error("leaprun errored out during shutdown!")
            return False
    return True


def leaprun_echoback_test(bogus: str) -> bool:
    """
    Test if leaprun properly passes some short lines of text to and from an
    action that echoes back input.
    """

    if bogus != "":
        return False
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "test-cat-root",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    ) as leaprun_proc:
        assert leaprun_proc.stdin is not None
        leaprun_proc.stdin.write(b"This is a line of text.\n")
        leaprun_proc.stdin.flush()
        leaprun_proc.stdin.write(b"This is another line.\n")
        leaprun_proc.stdin.flush()
        leaprun_proc.stdin.write(b"And this is a third.\n")
        leaprun_proc.stdin.flush()
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[0] == (
            b"This is a line of text.\n"
            b"This is another line.\n"
            b"And this is a third.\n"
        ):
            return True
        logging.error(
            "leaprun stdout not as expected! stdout: '%s', stderr: '%s'",
            leaprun_result[0],
            leaprun_result[1],
        )
    return False


def leaprun_echoback_8k_test(bogus: str) -> bool:
    """
    Test if leaprun properly passes an 8 KiB block of bytes to and from an
    action that echoes back input.
    """

    if bogus != "":
        return False
    with open("/dev/urandom", "rb") as rand_file:
        rand_block: bytes = rand_file.read(8192)
    if len(rand_block) != 8192:
        logging.error("Could not read 8k random block from /dev/urandom!")
        return False
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "test-cat-root",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    ) as leaprun_proc:
        assert leaprun_proc.stdin is not None
        leaprun_proc.stdin.write(rand_block)
        leaprun_proc.stdin.flush()
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[0] == rand_block:
            return True
        logging.error(
            "leaprun stdout not as expected! stdout: '%s', stderr: '%s'",
            leaprun_result[0],
            leaprun_result[1],
        )
    return False


def leaprun_stdin_ignored_test(bogus: str) -> bool:
    """
    Test if leaprun works properly when privleapd ignores stdin messages
    from it.
    """

    if bogus != "":
        return False
    ret_val: bool = True

    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "test-cat-root-nostdin",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    ) as leaprun_proc:
        assert leaprun_proc.stdin is not None
        leaprun_proc.stdin.write(b"This is a line of text.\n")
        leaprun_proc.stdin.flush()
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[0] != b"":
            logging.error(
                "leaprun stdout stream is not empty! Contents: '%s'",
                leaprun_result[0],
            )
            ret_val = False
        if leaprun_result[1] != b"":
            logging.error(
                "leaprun stderr stream is not empty! Contents: '%s'",
                leaprun_result[1],
            )
            ret_val = False
        if leaprun_proc.returncode != 0:
            logging.error("leaprun errored out during shutdown!")
            ret_val = False
    return ret_val


def leaprun_filter_env_var_test_stdout(
    stdout_data: bytes, is_stdout: bool
) -> bytes:
    """
    Filters out non-deterministic environment variables from the output of the
    leaprun env var tests.
    """

    if not is_stdout:
        return stdout_data
    stdout_parts: list[bytes] = stdout_data.split(b"\n")
    stdout_parts_out: list[bytes] = []
    for stdout_part in stdout_parts:
        if stdout_part == b"":
            continue
        if any(
            [
                stdout_part.startswith(b"ADTTMP="),
                stdout_part.startswith(b"AUTOPKGTEST_ARTIFACTS="),
                stdout_part.startswith(b"AUTOPKGTEST_TMP="),
                stdout_part.startswith(b"ADT_ARTIFACTS="),
                stdout_part.startswith(b"AUTOPKGTEST_TESTBED_ARCH="),
                stdout_part.startswith(b"AUTOPKGTEST_TEST_ARCH="),
                stdout_part.startswith(b"DEB_BUILD_OPTIONS="),
                stdout_part.startswith(b"COVERAGE_PROCESS_START="),
                stdout_part.startswith(b"COVERAGE_FILE="),
                stdout_part.startswith(b"PYTHONPATH="),
                stdout_part.startswith(b"SHLVL="),
                stdout_part.startswith(b"ADT_NORMAL_USER="),
                stdout_part.startswith(b"AUTOPKGTEST_NORMAL_USER="),
                stdout_part.startswith(b"DBUS_SESSION_BUS_ADDRESS="),
                stdout_part.startswith(b"INVOCATION_ID="),
                stdout_part.startswith(b"MEMORY_PRESSURE_WATCH="),
                stdout_part.startswith(b"MEMORY_PRESSURE_WRITE="),
                stdout_part.startswith(b"SYSTEMD_EXEC_PID="),
                stdout_part.startswith(b"TERM="),
                stdout_part.startswith(b"XDG_RUNTIME_DIR="),
                stdout_part.startswith(b"XDG_SESSION_CLASS="),
                stdout_part.startswith(b"XDG_SESSION_ID="),
                stdout_part.startswith(b"XDG_SESSION_TYPE="),
                stdout_part.startswith(b"PRIVLEAP_TEST_ENV="),
            ]
        ):
            continue
        stdout_parts_out.append(stdout_part)
    return b"\n".join(stdout_parts_out) + b"\n"


# pylint: disable=too-many-statements
def run_leaprun_tests() -> None:
    """
    Runs all tests on the leaprun executable.
    """

    ## ---
    leaprun_assert_command(
        ["leaprun"],
        exit_code=1,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.leaprun_help,
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-free",
            "test-act-grouprestrict-userpermit",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.leaprun_help,
    )
    leaprun_assert_command(
        ["leaprun", "--check"],
        exit_code=1,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.leaprun_help,
    )
    leaprun_assert_command(
        [
            "leaprun",
            "--check",
            "1",
            "2",
            "3",
            "4",
            "5",
            "6",
            "7",
            "8",
            "9",
            "10",
            "11",
            "12",
            "13",
            "14",
            "15",
            "16",
            "17",
            "18",
            "19",
            "20",
            "21",
            "22",
            "23",
            "24",
            "25",
            "26",
            "27",
            "28",
            "29",
            "30",
            "31",
            "32",
            "33",
            "34",
            "35",
            "36",
            "37",
            "38",
            "39",
            "40",
            "41",
            "42",
            "43",
            "44",
            "45",
            "46",
            "47",
            "48",
            "49",
            "50",
            "51",
            "52",
            "53",
            "54",
            "55",
            "56",
            "57",
            "58",
            "59",
            "60",
            "61",
            "62",
            "63",
            "64",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.leaprun_help,
    )
    ## ---
    start_privleapd_subprocess([])
    leaprun_assert_command(
        ["leaprun", "test"],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.privleapd_connection_failed,
    )
    ## ---
    leaprun_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    stop_privleapd_subprocess()
    leaprun_assert_command(
        ["leaprun", "test-act-free"],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.privleapd_connection_failed,
    )
    ## ---
    start_privleapd_subprocess([])
    leaprun_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-nonexistent",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.test_act_nonexistent_unauthorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-userrestrict",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.test_act_userrestrict_unauthorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-grouprestrict",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.test_act_grouprestrict_unauthorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-grouppermit-userrestrict",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-grouppermit-userrestrict\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-grouprestrict-userpermit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-grouprestrict-userpermit\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-target-user",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.test_act_target_user,
    )
    ## ---
    leaprun_assert_command(
        ["leapctl", "--create", "privleaptesttwo"],
        exit_code=0,
        stdout_data=PlTestData.privleaptesttwo_socket_created,
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-privleap-grouppermit",
        ],
        exit_code=0,
        setpriv_user="privleaptesttwo",
        stdout_data=b"test-act-privleap-grouppermit\n",
    )
    leaprun_assert_command(
        ["leapctl", "--destroy", "privleaptesttwo"],
        exit_code=0,
        stdout_data=PlTestData.privleaptesttwo_socket_destroyed,
    )
    ## ---
    leaprun_assert_command(
        ["leapctl", "--create", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_created,
    )
    leaprun_assert_command(
        ["leaprun", "test-act-target-group"],
        exit_code=0,
        stdout_data=PlTestData.test_act_target_group,
    )
    ## ---
    leaprun_assert_command(
        ["leaprun", "test-act-userrestrict"],
        exit_code=0,
        stdout_data=b"test-act-userrestrict\n",
    )
    leaprun_assert_command(
        ["leapctl", "--destroy", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_destroyed,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-target-user-and-group",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.test_act_target_user_and_group,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-missing-user",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-missing-user\n",
    )
    ## ---
    leaprun_assert_command(
        ["leaprun", "test-act-free"],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-free\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-userpermit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-userpermit\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-multi-equals",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"abc=def\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-grouppermit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-grouppermit\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-grouppermit-userpermit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-grouppermit-userpermit\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-sudopermit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-sudopermit\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-multiuser-permit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-multiuser-permit\n",
    )
    leaprun_assert_command(
        ["leaprun", "test-act-multiuser-permit"],
        exit_code=0,
        setpriv_user="sys",
        stdout_data=b"test-act-multiuser-permit\n",
    )
    leaprun_assert_command(
        ["leaprun", "test-act-multiuser-permit"],
        exit_code=0,
        setpriv_user="messagebus",
        stdout_data=b"test-act-multiuser-permit\n",
    )
    leaprun_assert_command(
        ["leaprun", "test-act-multiuser-permit"],
        exit_code=1,
        setpriv_user="bin",
        stderr_data=PlTestData.test_act_multiuser_permit_unauthorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-multigroup-permit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-multigroup-permit\n",
    )
    leaprun_assert_command(
        ["leaprun", "test-act-multigroup-permit"],
        exit_code=0,
        setpriv_user="sys",
        stdout_data=b"test-act-multigroup-permit\n",
    )
    leaprun_assert_command(
        ["leaprun", "test-act-multigroup-permit"],
        exit_code=0,
        setpriv_user="messagebus",
        stdout_data=b"test-act-multigroup-permit\n",
    )
    leaprun_assert_command(
        ["leaprun", "test-act-multigroup-permit"],
        exit_code=1,
        setpriv_user="bin",
        stderr_data=PlTestData.test_act_multigroup_permit_unauthorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-multiuser-multigroup-permit",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-multiuser-multigroup-permit\n",
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-multiuser-multigroup-permit",
        ],
        exit_code=0,
        setpriv_user="sys",
        stdout_data=b"test-act-multiuser-multigroup-permit\n",
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-multiuser-multigroup-permit",
        ],
        exit_code=0,
        setpriv_user="messagebus",
        stdout_data=b"test-act-multiuser-multigroup-permit\n",
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-multiuser-multigroup-permit",
        ],
        exit_code=1,
        setpriv_user="bin",
        stderr_data=PlTestData.test_act_multiuser_multigroup_permit_unauthorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-exit240",
        ],
        exit_code=240,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-exit240\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-stderr",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stderr_data=b"test-act-stderr\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-stdout-stderr-interleaved",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"stdout00\nstdout01\n",
        stderr_data=b"stderr00\nstderr01\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-rootdata",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.test_act_rootdata,
        filter_func=leaprun_filter_env_var_test_stdout,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-userdata",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.test_act_userdata,
        filter_func=leaprun_filter_env_var_test_stdout,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "--check",
            "test-act-free",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.test_act_free_authorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "-c",
            "--",
            "test-act-free",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.test_act_free_authorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "--check",
            "test-act-userrestrict",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.test_act_userrestrict_unauthorized,
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "--check",
            "test-act-free",
            "test-act-grouppermit-userrestrict",
            "test-act-nonsenseabc",
            "test-act-nonsensedef",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stdout_data=PlTestData.test_act_multi_auth,
        stderr_data=PlTestData.test_act_multi_unauth,
    )
    ## ---
    leaprun_assert_function(
        write_new_config_file,
        "added_actions_config_file",
        "Write config file with added actions",
    )
    leaprun_assert_command(
        ["leapctl", "--reload"],
        exit_code=0,
        stdout_data=b"privleapd configuration reload successful.\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-added1",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-added1\n",
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-added2",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-added2\n",
    )
    ## ---
    leaprun_assert_function(
        try_remove_config_file,
        "added_actions_config_file",
        "Remove added actions config file",
    )
    leaprun_assert_command(
        ["leapctl", "--reload"],
        exit_code=0,
        stdout_data=b"privleapd configuration reload successful.\n",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-added1",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.test_act_added1_unauthorized,
    )
    leaprun_assert_command(
        [
            "leaprun",
            "test-act-added2",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.test_act_added2_unauthorized,
    )
    ## ---
    leaprun_assert_function(
        write_new_config_file,
        "added_actions_bad_config_file",
        "Write bad config file with added actions",
    )
    leaprun_assert_command(
        ["leapctl", "--reload"],
        exit_code=1,
        stderr_data=b"ERROR: privleapd failed to reload configuration!\n",
    )
    leaprun_assert_function(
        try_remove_config_file,
        "added_actions_bad_config_file",
        "Remove bad added actions config file",
    )
    ## ---
    leaprun_assert_command(
        [
            "leaprun",
            "--",
            "test-act-grouppermit-userrestrict",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-grouppermit-userrestrict\n",
    )
    ## ---
    leaprun_assert_command(
        ["leaprun", "qwe123!@#"],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=b"ERROR: Signal name 'qwe123!@#' is invalid!\n",
    )
    # ---
    leaprun_assert_command(
        ["leaprun", "--user-override=qwerty", "test-act-multiuser-permit"],
        exit_code=1,
        stderr_data=b"ERROR: Account 'qwerty' does not exist!\n",
    )
    # ---
    leaprun_assert_command(
        ["leaprun", "--user-override=9999", "test-act-multiuser-permit"],
        exit_code=1,
        stderr_data=b"ERROR: Account '9999' does not exist!\n",
    )
    # ---
    leaprun_assert_command(
        ["leaprun", "--user-override=messagebus", "test-act-multiuser-permit"],
        exit_code=0,
        stdout_data=b"test-act-multiuser-permit\n",
    )
    # ---
    leaprun_assert_command(
        [
            "leaprun",
            f"--user-override={str(pwd.getpwnam("messagebus").pw_uid)}",
            "test-act-multiuser-permit",
        ],
        exit_code=0,
        stdout_data=b"test-act-multiuser-permit\n",
    )
    # ---
    leaprun_assert_command(
        [
            "leaprun",
            "--user-override=messagebus",
            "--",
            "test-act-multiuser-permit",
        ],
        exit_code=0,
        stdout_data=b"test-act-multiuser-permit\n",
    )
    # ---
    leaprun_assert_command(
        ["leaprun", "--user-override=bin", "test-act-multiuser-permit"],
        exit_code=1,
        stderr_data=PlTestData.test_act_multiuser_permit_unauthorized,
    )
    # ---
    leaprun_assert_command(
        ["leapctl", "--create", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_created,
    )
    leaprun_assert_command(
        [
            "leaprun",
            "--user-override=messagebus",
            "--user-override-fakeroot-only",
            "test-act-multiuser-permit",
        ],
        exit_code=0,
        stdout_data=b"test-act-multiuser-permit\n",
    )
    # ---
    leaprun_assert_command(
        [
            "leaprun",
            "--user-override=bin",
            "--user-override-fakeroot-only",
            "test-act-multiuser-permit",
        ],
        exit_code=0,
        stdout_data=b"test-act-multiuser-permit\n",
    )
    leaprun_assert_command(
        ["leapctl", "--destroy", "root"],
        exit_code=0,
        stdout_data=PlTestData.root_socket_destroyed,
    )
    # ---
    leaprun_assert_command(
        [
            "env",
            "FAKEROOTKEY=12345",
            "leaprun",
            "--user-override=messagebus",
            "--user-override-fakeroot-only",
            "test-act-multiuser-permit",
        ],
        exit_code=0,
        stdout_data=b"test-act-multiuser-permit\n",
    )
    # ---
    leaprun_assert_command(
        [
            "env",
            "FAKEROOTKEY=12345",
            "leaprun",
            "--user-override=messagebus",
            "--user-override-fakeroot-only",
            "--",
            "test-act-multiuser-permit",
        ],
        exit_code=0,
        stdout_data=b"test-act-multiuser-permit\n",
    )
    # ---
    leaprun_assert_command(
        [
            "env",
            "FAKEROOTKEY=12345",
            "leaprun",
            "--user-override=bin",
            "--user-override-fakeroot-only",
            "test-act-multiuser-permit",
        ],
        exit_code=1,
        stderr_data=PlTestData.test_act_multiuser_permit_unauthorized,
    )
    # ---
    leaprun_assert_command(
        [
            "leaprun",
            "--user-override-fakeroot-only",
            "test-act-multiuser-permit",
        ],
        exit_code=1,
        stderr_data=PlTestData.user_override_fakeroot_only_invalid,
    )
    ## ---
    stop_privleapd_subprocess()
    leaprun_assert_function(
        leaprun_server_invalid_msg_seq_test,
        "",
        "Leaprun invalid response test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_pty_terminator_test,
        "",
        "Leaprun pty terminator test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_server_late_cutoff_test, "", "Leaprun server late cutoff test"
    )
    ## ---
    leaprun_assert_function(
        leaprun_server_early_cutoff_exec_test,
        "",
        "Leaprun server early cutoff exec test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_server_early_cutoff_query_test,
        "",
        "Leaprun server early cutoff query test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_terminate_test, "", "Leaprun terminate test"
    )
    ## ---
    leaprun_assert_function(
        leaprun_midaction_cutoff_test, "", "Leaprun midaction cutoff test"
    )
    ## ---
    leaprun_assert_function(
        leaprun_multi_unauthorized_test, "", "leaprun multi unauthorized test"
    )
    ## ---
    leaprun_assert_function(
        leaprun_unauth_after_trigger_test,
        "",
        "Leaprun unauth after trigger test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_auth_during_exec_test,
        "",
        "Leaprun auth during exec test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_multi_authorized_test, "", "leaprun multi authorized test"
    )
    ## ---
    leaprun_assert_function(
        leaprun_access_check_end_during_exec_test,
        "",
        "Leaprun access check end during exec test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_access_check_end_before_results_test,
        "",
        "Leaprun access check end before results test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_trigger_error_during_check_test,
        "",
        "Leaprun trigger error during check test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_trigger_error_test,
        "",
        "Leaprun trigger error test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_multi_trigger_test,
        "",
        "Leaprun multi trigger test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_trigger_during_check_test,
        "",
        "Leaprun trigger during check test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_result_stdout_before_trigger_test,
        "",
        "Leaprun result stdout before trigger test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_result_stderr_before_trigger_test,
        "",
        "Leaprun result stderr before trigger test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_result_exitcode_before_trigger_test,
        "",
        "Leaprun result exitcode before trigger test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_stdin_nonblocking_test,
        "",
        "Leaprun stdin non-blocking test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_stdin_end_test,
        "",
        "Leaprun stdin pre-closed test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_stdin_end_test,
        "devnull",
        "Leaprun stdin /dev/null test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_stdin_end_test,
        "run_and_close",
        "Leaprun run and close stdin test",
    )
    ## ---
    start_privleapd_subprocess([])
    leaprun_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    leaprun_assert_function(
        leaprun_echoback_test,
        "",
        "Leaprun echoback test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_echoback_8k_test,
        "",
        "Leaprun echoback 8k test",
    )
    ## ---
    leaprun_assert_function(
        leaprun_stdin_ignored_test,
        "",
        "Leaprun stdin ignored test",
    )
    stop_privleapd_subprocess()
    ## ---

    logging.info(
        "leaprun passed asserts: %s, failed asserts: %s",
        leaprun_asserts_passed,
        leaprun_asserts_failed,
    )


def id_to_config_info(file_id: str) -> tuple[str, str]:
    """
    Maps a config file ID to a (name, contents) tuple.
    """

    target_path: Path
    target_contents: str

    match file_id:
        case "bad_name_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "invalid%config.conf"
            )
            target_contents = PlTestData.invalid_filename_test_config_file
        case "crash_config_file":
            target_path = Path(PlTestGlobal.privleap_conf_dir, "crash.conf")
            target_contents = PlTestData.crash_config_file
        case "duplicate_action_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "duplicate.conf"
            )
            target_contents = PlTestData.duplicate_action_config_file
        case "wrongorder_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "wrongorder.conf"
            )
            target_contents = PlTestData.wrongorder_config_file
        case "duplicate_keys_config_file":
            target_path = Path(PlTestGlobal.privleap_conf_dir, "dupkeys.conf")
            target_contents = PlTestData.duplicate_keys_config_file
        case "absent_command_directive_config_file":
            target_path = Path(PlTestGlobal.privleap_conf_dir, "absent.conf")
            target_contents = PlTestData.absent_command_directive_config_file
        case "invalid_action_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "invalidaction.conf"
            )
            target_contents = PlTestData.invalid_action_config_file
        case "added_actions_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "added_actions.conf"
            )
            target_contents = PlTestData.added_actions_config_file
        case "added_actions_bad_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "added_actions_bad.conf"
            )
            target_contents = PlTestData.added_actions_bad_config_file
        case "bad_target_ident_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "bad_target_ident.conf"
            )
            target_contents = PlTestData.bad_target_ident_config_file
        case "unrecognized_header_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "unrec_header.conf"
            )
            target_contents = PlTestData.unrecognized_header_config_file
        case "missing_auth_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "missing_auth.conf"
            )
            target_contents = PlTestData.missing_auth_config_file
        case "nonexistent_restrict_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "nonexistent_restrict.conf"
            )
            target_contents = PlTestData.nonexistent_restrict_config_file
        case "deploy_local_config_file":
            target_path = Path(
                PlTestGlobal.privleap_deploy_local_conf_dir,
                "deploy_local.conf",
            )
            target_contents = PlTestData.deploy_local_config_file
        case "system_local_config_file":
            target_path = Path(
                PlTestGlobal.privleap_system_local_conf_dir,
                "system_local.conf",
            )
            target_contents = PlTestData.system_local_config_file
        case "new_persistent_users_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "new_persistent_users.conf"
            )
            target_contents = PlTestData.new_persistent_users_config_file
        case "stream_stdin_good_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "stream_stdin_good.conf"
            )
            target_contents = PlTestData.stream_stdin_good_config_file
        case "stream_stdin_bad_one_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "stream_stdin_bad_one.conf"
            )
            target_contents = PlTestData.stream_stdin_bad_one_config_file
        case "stream_stdin_bad_two_config_file":
            target_path = Path(
                PlTestGlobal.privleap_conf_dir, "stream_stdin_bad_two.conf"
            )
            target_contents = PlTestData.stream_stdin_bad_two_config_file
        case _:
            raise ValueError(f"Unrecognized file ID '{file_id}'")

    return (str(target_path), target_contents)


def write_new_config_file(file_id: str) -> bool:
    """
    Writes a new config file by ID. Used for testing various things that
    involve changing configuration.
    """

    try:
        name_contents_data: tuple[str, str] = id_to_config_info(file_id)
        target_path: str = name_contents_data[0]
        target_contents: str = name_contents_data[1]
        with open(target_path, "w", encoding="utf-8") as config_file:
            config_file.write(target_contents)
            return True
    except Exception:
        return False


def try_remove_config_file(file_id: str) -> bool:
    """
    Removes a config file by ID.
    """

    try:
        return try_remove_file(id_to_config_info(file_id)[0])
    except Exception:
        return False


def privleapd_set_insecure_owner(target_path: str) -> bool:
    """
    Sets the ownership of the specified file or directory to 1000:1000.
    """

    try:
        os.chown(
            target_path,
            1000,
            1000,
        )
    except Exception:
        return False
    return True


def privleapd_set_insecure_mode(target_path: str) -> bool:
    """
    Sets the mode of the specified file or directory to 777.
    """

    try:
        os.chmod(
            target_path,
            0o777,
        )
    except Exception:
        return False
    return True


def privleapd_set_secure_owner(target_path: str) -> bool:
    """
    Sets the ownership of the specified file or directory to root:root.
    """

    try:
        os.chown(target_path, 0, 0)
    except Exception:
        return False
    return True


def privleapd_set_secure_mode(target_path: str) -> bool:
    """
    Sets the mode of the specified file or directory to 644 for files, or 755
    for directories.
    """

    ## We don't actually use the 644 codepath here (we never have the need to
    ## set a file's permissions back to a secure value), but in case we do in
    ## the future, we handle that edge case too.
    try:
        if Path(target_path).is_dir():
            os.chmod(target_path, 0o755)
        else:
            os.chmod(target_path, 0o644)
    except Exception:
        return False
    return True


def privleapd_check_persistent_users_test(bogus: str) -> bool:
    """
    Ensures all persistent users configured in privleapd's test configuration
    have comm sockets created automatically.
    """

    if bogus != "":
        return False
    ## This is duplicated from data in primary_test_config_file in
    ## run_test_util.py, since part of the test in that config file is to ensure
    ## the config parser can handle multiple [persistent-users] sections, making
    ## it difficult to store the list of persistent users in a central location
    ## that everything else uses.
    persistent_user_list: list[str] = ["sys", "bin", "uucp", "messagebus"]
    persistent_uid_list: list[int] = [
        pwd.getpwnam(x).pw_uid for x in persistent_user_list
    ]
    for uid in persistent_uid_list:
        if not Path(PlTestGlobal.privleap_state_comm_dir, str(uid)).exists():
            return False
    return True


def privleapd_bad_config_file_test(test_type: str) -> bool:
    """
    Tests how privleapd handles a bad config file.
    """

    expect_privleapd_stderr: list[str] = []
    match test_type:
        case "bad_config_file":
            expect_privleapd_stderr = PlTestData.bad_config_file_lines
        case "duplicate_action_config_file":
            expect_privleapd_stderr = (
                PlTestData.duplicate_actions_config_file_lines
            )
        case "wrongorder_config_file":
            expect_privleapd_stderr = PlTestData.wrongorder_config_file_lines
        case "duplicate_keys_config_file":
            expect_privleapd_stderr = (
                PlTestData.duplicate_keys_config_file_lines
            )
        case "absent_command_directive_config_file":
            expect_privleapd_stderr = (
                PlTestData.absent_command_directive_config_file_lines
            )
        case "invalid_action_config_file":
            expect_privleapd_stderr = (
                PlTestData.invalid_action_config_file_lines
            )
        case "unrecognized_header_config_file":
            expect_privleapd_stderr = (
                PlTestData.unrecognized_header_config_file_lines
            )
        case "missing_auth_config_file":
            expect_privleapd_stderr = PlTestData.missing_auth_config_file_lines
        case "insecure_permissions_on_file":
            expect_privleapd_stderr = (
                PlTestData.insecure_permissions_on_file_lines
            )
        case "insecure_permissions_on_config_dir":
            expect_privleapd_stderr = (
                PlTestData.insecure_permissions_on_config_dir_lines
            )
        case "stream_stdin_bad_one_config_file":
            expect_privleapd_stderr = (
                PlTestData.stream_stdin_bad_one_config_file_lines
            )
        case "stream_stdin_bad_two_config_file":
            expect_privleapd_stderr = (
                PlTestData.stream_stdin_bad_two_config_file_lines
            )
    start_privleapd_subprocess([], allow_error_output=True)
    if not compare_privleapd_stderr(expect_privleapd_stderr):
        stop_privleapd_subprocess()
        return False
    stop_privleapd_subprocess()
    return True


def privleapd_bad_config_file_check_test(bogus: str) -> bool:
    """
    Tests how privleapd handles a bad config file when using --check-config.
    """

    if bogus != "":
        return False
    start_privleapd_subprocess(["--check-config"], allow_error_output=True)
    if not compare_privleapd_stderr(PlTestData.bad_config_file_check_lines):
        stop_privleapd_subprocess()
        return False
    stop_privleapd_subprocess()
    return True


def privleapd_control_disconnect_test(bogus: str) -> bool:
    """
    Tests how privleapd handles a control client that connects and then
    instantly disconnects.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.close_session()
    return compare_privleapd_stderr(PlTestData.control_disconnect_lines)


def username_uid_resolve(by_uid: str, user_name: str) -> str:
    """
    Returns the username or the UID of the username, depending on the value of
    by_uid.
    """

    user_id: str
    if by_uid == "by_uid":
        user_id = str(pwd.getpwnam(user_name).pw_uid)
    else:
        user_id = user_name
    return user_id


def privleapd_create_invalid_user_socket_test(by_uid: str) -> bool:
    """
    Tests how privleapd handles a control client that requests a socket to be
    created for a user that does not exist.
    """

    user_id: str
    expect_lines: list[str]
    if by_uid == "by_uid":
        user_id = "12345"
        expect_lines = PlTestData.control_create_invalid_uid_socket_lines
    else:
        user_id = "nonexistent"
        expect_lines = PlTestData.control_create_invalid_user_socket_lines
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(
        control_server_msg, PrivleapControlServerControlErrorMsg
    ):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(expect_lines):
        assert_success = False
    return assert_success


def privleapd_create_invalid_user_socket_and_bail_test(by_uid: str) -> bool:
    """
    Tests how privleapd handles a control client that requests a socket to be
    created for a user that does not exist, and then disconnects before
    privleapd can send a reply.
    """

    user_id: str
    expect_lines: list[str]
    if by_uid == "by_uid":
        user_id = "12345"
        expect_lines = PlTestData.create_invalid_uid_socket_and_bail_lines
    else:
        user_id = "nonexistent"
        expect_lines = PlTestData.create_invalid_user_socket_and_bail_lines
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        control_session: PrivleapSession = PrivleapSession(
            is_control_session=True
        )
        control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
        control_session.close_session()
        if compare_privleapd_stderr(expect_lines, quiet=i != 4):
            return True
    return False


def privleapd_destroy_invalid_user_socket_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    deleted for a user that does not exist.
    """

    user_id: str
    expect_lines: list[str]
    if by_uid == "by_uid":
        user_id = "12345"
        expect_lines = PlTestData.destroy_invalid_uid_socket_lines
    else:
        user_id = "nonexistent"
        expect_lines = PlTestData.destroy_invalid_user_socket_lines
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientDestroyMsg(user_id))
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(control_server_msg, PrivleapControlServerNouserMsg):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(expect_lines):
        assert_success = False
    return assert_success


def privleapd_create_user_socket_by_uid_test(bogus: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    created for a UID.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    assert_success: bool = True
    privleaptestone_uid_str: str = str(pwd.getpwnam("privleaptestone").pw_uid)
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(
        PrivleapControlClientCreateMsg(privleaptestone_uid_str)
    )
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(control_server_msg, PrivleapControlServerOkMsg):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(PlTestData.create_user_socket_once_lines):
        assert_success = False
    return assert_success


def privleapd_create_user_socket_twice_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    created for the same (existing) user twice in a row.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(control_server_msg, PrivleapControlServerOkMsg):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    control_session = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
    control_server_msg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(control_server_msg, PrivleapControlServerExistsMsg):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(PlTestData.create_user_socket_twice_lines):
        assert_success = False
    return assert_success


def privleapd_create_existing_user_socket_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    created for a user that already has a socket created, and then disconnects
    before privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        control_session: PrivleapSession = PrivleapSession(
            is_control_session=True
        )
        control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
        control_session.close_session()
        if compare_privleapd_stderr(
            PlTestData.create_existing_user_socket_and_bail_lines, quiet=i != 4
        ):
            return True
    return False


def privleapd_create_blocked_user_socket_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    created for a user that has a blocker socket in the way.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(
        control_server_msg, PrivleapControlServerControlErrorMsg
    ):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(
        PlTestData.create_blocked_user_socket_lines
    ):
        assert_success = False
    return assert_success


def privleapd_create_blocked_user_socket_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    created for a user that has a blocker socket in the way, and then
    disconnects before privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        control_session: PrivleapSession = PrivleapSession(
            is_control_session=True
        )
        control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
        control_session.close_session()
        if compare_privleapd_stderr(
            PlTestData.create_blocked_user_socket_and_bail_lines, quiet=i != 4
        ):
            return True
    return False


def privleapd_destroy_persistent_user_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    destroyed for a persistent user.
    """

    user_id: str = username_uid_resolve(by_uid, "uucp")
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientDestroyMsg(user_id))
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(
        control_server_msg, PrivleapControlServerPersistentUserMsg
    ):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(PlTestData.destroy_persistent_user_lines):
        assert_success = False
    return assert_success


def privleapd_destroy_missing_user_socket_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    destroyed for a user whose socket on the filesystem has been deleted.
    """

    user_id: str
    privleaptestone_uid_str: str = str(pwd.getpwnam("privleaptestone").pw_uid)
    if by_uid == "by_uid":
        user_id = privleaptestone_uid_str
    else:
        user_id = "privleaptestone"
    discard_privleapd_stderr()
    assert_success: bool = True
    try:
        os.unlink(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestone_uid_str,
            )
        )
    except Exception:
        return False
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientDestroyMsg(user_id))
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(control_server_msg, PrivleapControlServerOkMsg):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    destroy_missing_user_socket_lines: list[str] = (
        PlTestData.destroy_missing_user_socket_lines
    )
    destroy_missing_user_socket_lines[0] = destroy_missing_user_socket_lines[
        0
    ].replace("XXX_PRIVLEAPTESTONE_UID_XXX", privleaptestone_uid_str)
    if not compare_privleapd_stderr(destroy_missing_user_socket_lines):
        assert_success = False
    return assert_success


def privleapd_create_expected_disallowed_socket_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    created for a user that is marked as "expected disallowed".
    """

    user_id: str = username_uid_resolve(by_uid, "irc")
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
    control_server_msg: PrivleapMsg = control_session.get_msg()
    control_session.close_session()
    if not isinstance(
        control_server_msg, PrivleapControlServerExpectedDisallowedUserMsg
    ):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(
        PlTestData.create_expected_disallowed_socket_lines
    ):
        assert_success = False
    return assert_success


def privleapd_destroy_user_socket_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    destroyed for a user with a socket in existence, and then disconnects
    before privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        control_session: PrivleapSession = PrivleapSession(
            is_control_session=True
        )
        control_session.send_msg(PrivleapControlClientCreateMsg(user_id))
        _ = control_session.get_msg()
        control_session.close_session()
        discard_privleapd_stderr()
        control_session = PrivleapSession(is_control_session=True)
        control_session.send_msg(PrivleapControlClientDestroyMsg(user_id))
        control_session.close_session()
        if compare_privleapd_stderr(
            PlTestData.destroy_user_socket_and_bail_lines, quiet=i != 4
        ):
            return True
    return False


def privleapd_destroy_bad_user_socket_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a control client that requests a socket to be
    destroyed for a user with no socket in existence, and then disconnects
    before privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        control_session: PrivleapSession = PrivleapSession(
            is_control_session=True
        )
        control_session.send_msg(PrivleapControlClientDestroyMsg(user_id))
        control_session.close_session()
        if compare_privleapd_stderr(
            PlTestData.destroy_bad_user_socket_and_bail_lines, quiet=i != 4
        ):
            return True
    return False


def privleapd_send_invalid_control_message_test(bogus: str) -> bool:
    """
    Test how privleapd handles an entirely invalid message sent by a control
    client.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    assert control_session.backend_socket is not None
    ## privleap message packets are simply length-prefixed binary blobs, with the
    ## length specified as a 4-byte big-endian integer.
    socket_send_raw_bytes(
        control_session.backend_socket, b"\x00\x00\x00\x0dBOB asdfghjkl"
    )
    control_session.close_session()
    if not compare_privleapd_stderr(
        PlTestData.send_invalid_control_message_lines
    ):
        return False
    return True


def privleapd_send_corrupted_control_message_test(bogus: str) -> bool:
    """
    Test how privleapd handles a corrupted message sent by a control client.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    assert control_session.backend_socket is not None
    socket_send_raw_bytes(
        control_session.backend_socket,
        b"\x00\x00\x00\x16CREATE 1 root badparam",
    )
    control_session.close_session()
    if not compare_privleapd_stderr(
        PlTestData.send_corrupted_control_message_lines
    ):
        return False
    return True


def privleapd_bail_comm_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that immediately disconnects after
    connecting.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.close_session()
    if not compare_privleapd_stderr(PlTestData.bail_comm_lines):
        return False
    return True


def privleapd_send_invalid_comm_message_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a corrupted message sent by a comm client.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    assert comm_session.backend_socket is not None
    ## privleap message packets are simply length-prefixed binary blobs, with the
    ## length specified as a 4-byte big-endian integer.
    socket_send_raw_bytes(
        comm_session.backend_socket, b"\x00\x00\x00\x0fBOB 1 asdfghjkl"
    )
    comm_session.close_session()
    if not compare_privleapd_stderr(
        PlTestData.send_invalid_comm_message_lines
    ):
        return False
    return True


def privleapd_send_nonexistent_signal_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that requests a nonexistent action
    to be run, and then disconnects before privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        comm_session: PrivleapSession = PrivleapSession(user_id)
        comm_session.send_msg(PrivleapCommClientSignalMsg("nonexistent"))
        comm_session.close_session()
        part1_passed: bool = False
        part2_passed: bool = False
        if compare_privleapd_stderr(
            PlTestData.send_nonexistent_signal_and_bail_lines_part1,
            quiet=i != 4,
        ):
            part1_passed = True
        ## privleapd waits about 3 seconds before sending the UNAUTHORIZED
        ## message for security reasons
        time.sleep(3)
        if compare_privleapd_stderr(
            PlTestData.unauthorized_broken_pipe_lines, quiet=i != 4
        ):
            part2_passed = True
        if part1_passed and part2_passed:
            return True
    return False


def privleapd_send_userrestrict_signal_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that requests an action to be run
    that the user is not permitted to run, and then disconnects before
    privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        comm_session: PrivleapSession = PrivleapSession(user_id)
        comm_session.send_msg(
            PrivleapCommClientSignalMsg("test-act-userrestrict")
        )
        comm_session.close_session()
        part1_passed: bool = False
        part2_passed: bool = False
        if compare_privleapd_stderr(
            PlTestData.send_userrestrict_signal_and_bail_lines_part1,
            quiet=i != 4,
        ):
            part1_passed = True
        ## privleapd waits about 3 seconds before sending the UNAUTHORIZED
        ## message for security reasons
        time.sleep(3)
        if compare_privleapd_stderr(
            PlTestData.unauthorized_broken_pipe_lines, quiet=i != 4
        ):
            part2_passed = True
        if part1_passed and part2_passed:
            return True
    return False


def privleapd_send_grouprestrict_signal_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that requests an action to be run
    that the user is not in a group that is permitted to run, and then
    disconnects before privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        comm_session: PrivleapSession = PrivleapSession(user_id)
        comm_session.send_msg(
            PrivleapCommClientSignalMsg("test-act-grouprestrict")
        )
        comm_session.close_session()
        part1_passed: bool = False
        part2_passed: bool = False
        if compare_privleapd_stderr(
            PlTestData.send_grouprestrict_signal_and_bail_lines_part1,
            quiet=i != 4,
        ):
            part1_passed = True
        ## privleapd waits about 3 seconds before sending the UNAUTHORIZED
        ## message for security reasons
        time.sleep(3)
        if compare_privleapd_stderr(
            PlTestData.unauthorized_broken_pipe_lines, quiet=i != 4
        ):
            part2_passed = True
        if part1_passed and part2_passed:
            return True
    return False


def privleapd_check_signal_response_helper(
    test_action: str,
    target_user_id: str,
) -> Tuple[bytes, bytes, int, bool, bool]:
    """
    Test how privleapd handles a comm client that requests a specific action to
    be run. This function actually runs the action, and sends the result back
    to privleapd_check_signal_response_test.
    """

    comm_session: PrivleapSession = PrivleapSession(target_user_id)
    try:
        comm_session.send_msg(PrivleapCommClientSignalMsg(test_action))
    except Exception:
        logging.error("Unable to send SIGNAL to privleapd!")
        comm_session.close_session()
        return (b"", b"", 0, False, True)
    accumulated_stdout: bytes = b""
    accumulated_stderr: bytes = b""
    returned_exitcode: int = 0
    returned_unauthorized: bool = False
    error_result: bool = False
    while True:
        try:
            comm_session_msg = comm_session.get_msg()
            if isinstance(comm_session_msg, PrivleapCommServerUnauthorizedMsg):
                returned_unauthorized = True
                break
            if isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
                continue

            if isinstance(comm_session_msg, PrivleapCommServerResultStdoutMsg):
                accumulated_stdout += comm_session_msg.stdout_bytes
            elif isinstance(
                comm_session_msg, PrivleapCommServerResultStderrMsg
            ):
                accumulated_stderr += comm_session_msg.stderr_bytes
            elif isinstance(
                comm_session_msg, PrivleapCommServerResultExitcodeMsg
            ):
                returned_exitcode = comm_session_msg.exit_code
                break
            else:
                logging.error(
                    "Unexpected message type '%s' retrieved!",
                    type(comm_session_msg),
                )
                error_result = True
                break
        except Exception:
            logging.info("Failed to retrieve response message!")
            error_result = True
            break
    comm_session.close_session()
    return (
        accumulated_stdout,
        accumulated_stderr,
        returned_exitcode,
        returned_unauthorized,
        error_result,
    )


# pylint: disable=too-many-locals
def privleapd_check_signal_response_test(test_data: str) -> bool:
    """
    Test how privleapd handles a comm client that requests a specific action to
    be run. General test function usable for basically any signal.
    """

    test_bits: list[str] = test_data.split("|")
    assert len(test_bits) == 2
    by_uid: str = test_bits[0]
    test_type: str = test_bits[1]
    expect_stdout_data: bytes = b""
    expect_stderr_data: bytes = b""
    expect_exitcode: int = 0
    expect_unauthorized: bool = False
    expect_error_result: bool = False
    expect_privleapd_stderr: list[str] = []
    test_action: str | None = None
    target_user_id: str = "privleaptestone"
    match test_type:
        case "test-act-invalid-bash":
            expect_stderr_data = (
                b"/usr/bin/bash: line 1: ahem,: command not " b"found\n"
            )
            expect_exitcode = 127
            expect_privleapd_stderr = PlTestData.send_invalid_bash_signal_lines
            test_action = "test-act-invalid-bash"
        case "test-act-added1-success":
            expect_stdout_data = b"test-act-added1\n"
            expect_privleapd_stderr = PlTestData.test_act_added1_success_lines
            test_action = "test-act-added1"
        case "test-act-added2-success":
            expect_stdout_data = b"test-act-added2\n"
            expect_privleapd_stderr = PlTestData.test_act_added2_success_lines
            test_action = "test-act-added2"
        case "test-act-added1-failure":
            expect_unauthorized = True
            expect_privleapd_stderr = PlTestData.test_act_added1_failure_lines
            test_action = "test-act-added1"
        case "test-act-added2-failure":
            expect_unauthorized = True
            expect_privleapd_stderr = PlTestData.test_act_added2_failure_lines
            test_action = "test-act-added2"
        case "test-act-userpermit":
            expect_stdout_data = b"test-act-userpermit\n"
            expect_privleapd_stderr = (
                PlTestData.test_act_userpermit_success_lines
            )
            test_action = "test-act-userpermit"
        case "test-act-privleap-grouppermit-privleaptesttwo-success":
            expect_stdout_data = b"test-act-privleap-grouppermit\n"
            expect_privleapd_stderr = (
                PlTestData.test_act_privleap_grouppermit_privleaptesttwo_success_lines
            )
            test_action = "test-act-privleap-grouppermit"
            target_user_id = "privleaptesttwo"
        case "test-act-privleap-grouppermit-privleaptesttwo-kick":
            expect_error_result = True
            expect_privleapd_stderr = (
                PlTestData.test_act_privleap_grouppermit_privleaptesttwo_kick_lines
            )
            test_action = "test-act-privleap-grouppermit"
            target_user_id = "privleaptesttwo"
        case "test-act-nonexistent-restrict":
            expect_unauthorized = True
            expect_privleapd_stderr = (
                PlTestData.test_act_nonexistent_restrict_lines
            )
            test_action = "test-act-nonexistent-restrict"
        case "test-act-bad-target-user":
            expect_unauthorized = True
            expect_privleapd_stderr = PlTestData.test_act_bad_target_user_lines
            test_action = "test-act-bad-target-user"
        case "test-act-bad-target-group":
            expect_unauthorized = True
            expect_privleapd_stderr = (
                PlTestData.test_act_bad_target_group_lines
            )
            test_action = "test-act-bad-target-group"
        case "test-act-deploy-local":
            expect_stdout_data = b"test-act-deploy-local\n"
            expect_privleapd_stderr = (
                PlTestData.test_act_deploy_local_success_lines
            )
            test_action = "test-act-deploy-local"
        case "test-act-system-local":
            expect_stdout_data = b"test-act-system-local\n"
            expect_privleapd_stderr = (
                PlTestData.test_act_system_local_success_lines
            )
            test_action = "test-act-system-local"

    if by_uid == "by_uid":
        target_user_id = str(pwd.getpwnam(target_user_id).pw_uid)

    if test_action is None:
        return False
    discard_privleapd_stderr()

    accumulated_stdout: bytes
    accumulated_stderr: bytes
    returned_exitcode: int
    returned_unauthorized: bool
    error_result: bool
    (
        accumulated_stdout,
        accumulated_stderr,
        returned_exitcode,
        returned_unauthorized,
        error_result,
    ) = privleapd_check_signal_response_helper(test_action, target_user_id)

    assert_success: bool = True
    if error_result != expect_error_result:
        logging.error("Error result mismatch! Got error: %s", error_result)
        assert_success = False
    if accumulated_stdout != expect_stdout_data:
        logging.error("stdout mismatch!")
        logging.error("Stdout: %s", accumulated_stdout)
        assert_success = False
    if accumulated_stderr != expect_stderr_data:
        logging.error("stderr mismatch!")
        logging.error("Stderr: %s", accumulated_stderr)
        assert_success = False
    if returned_exitcode != expect_exitcode:
        logging.error("Exit code mismatch! Got code %s", returned_exitcode)
        assert_success = False
    if returned_unauthorized != expect_unauthorized:
        logging.error(
            "Unauthorized message mismatch! Got unauthorized: %s",
            returned_unauthorized,
        )
        assert_success = False
    if not compare_privleapd_stderr(expect_privleapd_stderr):
        assert_success = False
    return assert_success


def privleapd_send_valid_signal_and_bail_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that requests an action to be run
    that is valid and that the user can run, and then disconnects before
    privleapd can send a reply.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    ## This test is prone to race conditions, so we try 5 times and consider it
    ## good if one of those times passes.
    for i in range(5):
        comm_session: PrivleapSession = PrivleapSession(user_id)
        comm_session.send_msg(PrivleapCommClientSignalMsg("test-act-free"))
        comm_session.close_session()
        if compare_privleapd_stderr(
            PlTestData.send_valid_signal_and_bail_lines, quiet=i != 4
        ):
            return True
    return False


def privleapd_signal_then_access_check_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that sends a SIGNAL message, then
    an ACCESS_CHECK message.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientSignalMsg("test-act-noreturn"))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
        logging.error("Incorrect reply type to signal!")
        comm_session.close_session()
        return False
    comm_session.send_msg(
        PrivleapCommClientAccessCheckMsg(["test-act-noreturn"])
    )
    comm_session.close_session()
    if compare_privleapd_stderr(PlTestData.signal_then_access_check_lines):
        return True
    return False


def privleapd_stdin_flood_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a client that floods an action with stdin
    faster than the action can read it.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()

    with open("/dev/urandom", "rb") as rand_file:
        rand_block: bytes = rand_file.read(256 * 1024)

    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientSignalMsg("test-cat-root-slow"))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
        logging.error("Incorrect reply type to signal!")
        comm_session.close_session()
        return False
    ## Pipe buffers are generally 64 KiB under x86_64. If we sent data in 1
    ## KiB blocks, we would fill the buffer perfectly before hitting a
    ## blocking IO refusal. We want to test what happens when only part of the
    ## provided data can be written into the buffer, so we send data in 1.5
    ## KiB blocks. 64 KiB / 1.5 KiB = ~42.6, which works for this purpose.
    for i in range(int((256 * 1024) / 1536) + 1):
        comm_session.send_msg(
            PrivleapCommClientStdinMsg(rand_block[i * 1536 : i * 1536 + 1536])
        )
    comm_session.send_msg(PrivleapCommClientStdinEndMsg())
    recv_block: bytes = b""
    while len(recv_block) < len(rand_block):
        comm_session_msg = comm_session.get_msg()
        if not isinstance(comm_session_msg, PrivleapCommServerResultStdoutMsg):
            logging.error(
                "Expected RESULT_STDOUT, got %s!", comm_session_msg.name
            )
            comm_session.close_session()
            return False
        recv_block += comm_session_msg.stdout_bytes
    comm_session_msg = comm_session.get_msg()
    comm_session.close_session()
    if not isinstance(comm_session_msg, PrivleapCommServerResultExitcodeMsg):
        logging.error(
            "Expected RESULT_EXITCODE, got %s!", comm_session_msg.name
        )
        return False
    if not comm_session_msg.exit_code == 0:
        logging.error("test-cat-root-slow errored out!")
        return False
    if not rand_block == recv_block:
        logging.error("Send and received blocks do not match!")
        return False
    if compare_privleapd_stderr(PlTestData.test_cat_root_slow_success_lines):
        return True
    return False


def privleapd_stdin_done_twice_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a client that sends two STDIN_END messages
    during action runtime.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientSignalMsg("test-cat-root-slow"))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
        logging.error("Incorrect reply type to signal!")
        comm_session.close_session()
        return False
    comm_session.send_msg(PrivleapCommClientStdinEndMsg())
    comm_session.send_msg(PrivleapCommClientStdinEndMsg())
    comm_session.close_session()
    if compare_privleapd_stderr(PlTestData.test_stdin_done_twice_lines):
        return True
    return False


def privleapd_stdin_after_stdin_done_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a client that sends an STDIN_END message, then
    an STDIN message.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientSignalMsg("test-cat-root-slow"))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
        logging.error("Incorrect reply type to signal!")
        comm_session.close_session()
        return False
    comm_session.send_msg(PrivleapCommClientStdinEndMsg())
    comm_session.send_msg(PrivleapCommClientStdinMsg(b"abc\n"))
    comm_session.close_session()
    if compare_privleapd_stderr(PlTestData.test_stdin_after_stdin_done_lines):
        return True
    return False


def privleapd_cat_root_partial_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a client sending stdin to a process that
    closes its stdin while running.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientSignalMsg("test-cat-root-partial"))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
        logging.error("Incorrect reply type to signal!")
        comm_session.close_session()
        return False
    for i in range(8):
        try:
            comm_session.send_msg(
                PrivleapCommClientStdinMsg(bytes(str(i), encoding="utf-8"))
            )
        except ConnectionAbortedError:
            break
        time.sleep(0.25)
    did_exit: bool = False
    for i in range(12):
        comm_session_msg = comm_session.get_msg()
        if isinstance(comm_session_msg, PrivleapCommServerResultStdoutMsg):
            if comm_session_msg.stdout_bytes != bytes(
                str(i), encoding="utf-8"
            ):
                logging.error(
                    "Unexpected RESULT_STDOUT value %s!",
                    comm_session_msg.stdout_bytes,
                )
                comm_session.close_session()
                return False
        elif isinstance(comm_session_msg, PrivleapCommServerResultExitcodeMsg):
            did_exit = True
            if i > 5:
                logging.error("%s lines received, only expected up to 5!", i)
                comm_session.close_session()
                return False
            break
    comm_session.close_session()
    if not did_exit:
        logging.error("Action did not exit!")
        return False
    if compare_privleapd_stderr(
        PlTestData.test_cat_root_partial_success_lines
    ):
        return True
    return False


def privleapd_early_stdin_close_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a client sending STDIN_DONE when dealing with
    an action that doesn't immediately terminate in response to stdin being
    closed.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientSignalMsg("test-ignore-stdin"))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
        logging.error("Incorrect reply type to signal!")
        comm_session.close_session()
        return False
    comm_session.send_msg(PrivleapCommClientStdinEndMsg())
    comm_session_msg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerResultStdoutMsg):
        logging.error("Expected RESULT_STDOUT, got %s!", comm_session_msg.name)
        comm_session.close_session()
        return False
    if comm_session_msg.stdout_bytes != b"test-ignore-stdin\n":
        logging.error(
            "Unexpected stdout %s received!", comm_session_msg.stdout_bytes
        )
        comm_session.close_session()
        return False
    comm_session_msg = comm_session.get_msg()
    comm_session.close_session()
    if not isinstance(comm_session_msg, PrivleapCommServerResultExitcodeMsg):
        logging.error(
            "Expected RESULT_EXITCODE, got %s!", comm_session_msg.name
        )
        return False
    if not comm_session_msg.exit_code == 0:
        logging.error("test-cat-root-slow errored out!")
        return False
    if compare_privleapd_stderr(PlTestData.test_ignore_stdin_success_lines):
        return True
    return False


def privleapd_stdio_multi_flood_test(by_uid: str) -> bool:
    """
    Test how privleapd handles both a client and an action flooding stdio
    simultaneously.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()

    const_rand_block: bytes = subprocess.run(
        [
            "bash",
            "-c",
            "openssl enc -chacha20 -pass pass:test-flood -nosalt "
            + "</dev/zero 2>/dev/null | head -c262144",
        ],
        check=True,
        capture_output=True,
    ).stdout

    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientSignalMsg("test-flood"))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerTriggerMsg):
        logging.error("Incorrect reply type to signal!")
        comm_session.close_session()
        return False
    recv_block: bytes = b""
    assert comm_session.backend_socket is not None
    with open("/dev/urandom", "rb") as rand_file:
        while True:
            try:
                comm_session.send_msg(
                    PrivleapCommClientStdinMsg(rand_file.read(1024))
                )
            except ConnectionAbortedError:
                ## Connection probably closed, ignore.
                pass
            if (
                comm_session.backend_socket
                in select.select([comm_session.backend_socket], [], [], 0)[0]
            ):
                comm_session_msg = comm_session.get_msg()
                if isinstance(
                    comm_session_msg, PrivleapCommServerResultExitcodeMsg
                ):
                    if comm_session_msg.exit_code != 0:
                        logging.error("test-flood errored out!")
                        comm_session.close_session()
                        return False
                    break
                if isinstance(
                    comm_session_msg, PrivleapCommServerResultStdoutMsg
                ):
                    recv_block += comm_session_msg.stdout_bytes
                else:
                    logging.error(
                        "Expected RESULT_STDOUT or RESULT_EXITCODe, got %s!",
                        comm_session_msg.name,
                    )
                    comm_session.close_session()
                    return False
    comm_session.close_session()
    if const_rand_block != recv_block:
        logging.error("Received bytes do not match known-good bytes!")
        return False
    if compare_privleapd_stderr(PlTestData.test_flood_success_lines):
        return True
    return False


def privleapd_allowed_action_access_check_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that checks if they are allowed to
    run an action that they are allowed to run.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    assert_success: bool = True
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientAccessCheckMsg(["test-act-free"]))
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerAuthorizedMsg):
        logging.error("Incorrect reply type to access check!")
        assert_success = False
    else:
        if len(comm_session_msg.signal_name_list) > 1:
            logging.error("Too many signal names in reply to access check!")
            assert_success = False
        if comm_session_msg.signal_name_list[0] != "test-act-free":
            logging.error(
                "Reply to access check names signal '%s' rather than "
                + "'test-act-free'!",
                comm_session_msg.signal_name_list[0],
            )
    if not compare_privleapd_stderr(
        PlTestData.allowed_action_access_check_lines
    ):
        assert_success = False
    comm_session.close_session()
    return assert_success


def privleapd_disallowed_action_access_check_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that checks if they are allowed to
    run an action that they are allowed to run.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    assert_success: bool = True
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(
        PrivleapCommClientAccessCheckMsg(["test-act-userrestrict"])
    )
    comm_session_msg: PrivleapMsg = comm_session.get_msg()
    if not isinstance(comm_session_msg, PrivleapCommServerUnauthorizedMsg):
        logging.error("Incorrect reply type to access check!")
        assert_success = False
    else:
        if len(comm_session_msg.signal_name_list) > 1:
            logging.error("Too many signal names in reply to access check!")
            assert_success = False
        if comm_session_msg.signal_name_list[0] != "test-act-userrestrict":
            logging.error(
                "Reply to access check names signal '%s' rather than "
                + "'test-act-userrestrict'!",
                comm_session_msg.signal_name_list[0],
            )
    if not compare_privleapd_stderr(
        PlTestData.disallowed_action_access_check_lines
    ):
        assert_success = False
    return assert_success


def privleapd_leaprun_terminate_test(bogus: str) -> bool:
    """
    Test how privleapd handles leaprun terminating an action prematurely.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "test-act-noreturn",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as leaprun_proc:
        time.sleep(2)
        leaprun_proc.send_signal(signal.SIGINT)
        leaprun_proc.wait()

    if compare_privleapd_stderr(PlTestData.leaprun_terminate_lines):
        return True
    return False


def privleapd_leaprun_echoback_and_terminate_test(bogus: str) -> bool:
    """
    Test how privleapd handles leaprun terminating an echoback action
    prematurely.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    with subprocess.Popen(
        use_setpriv_maybe(
            [
                "leaprun",
                "test-cat-root",
            ],
            setpriv_user="privleaptestone",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    ) as leaprun_proc:
        assert leaprun_proc.stdin is not None
        leaprun_proc.stdin.write(b"This is a line of text.\n")
        leaprun_proc.stdin.flush()
        leaprun_proc.stdin.write(b"This is another line.\n")
        leaprun_proc.stdin.flush()
        time.sleep(1)
        leaprun_proc.send_signal(signal.SIGINT)
        time.sleep(1)
        leaprun_result: Tuple[bytes, bytes] = leaprun_proc.communicate()
        if leaprun_result[0] != (
            b"This is a line of text.\nThis is another line.\n"
        ):
            logging.error(
                "leaprun stdout not as expected! stdout: '%s', stderr: '%s'",
                leaprun_result[0],
                leaprun_result[1],
            )
            return False

    if compare_privleapd_stderr(PlTestData.leaprun_echoback_terminate_lines):
        return True
    return False


def privleapd_terminate_sent_first_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that send a TERMINATE message
    as the first message.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    comm_session.send_msg(PrivleapCommClientTerminateMsg())
    comm_session.close_session()
    if compare_privleapd_stderr(PlTestData.terminate_sent_first_lines):
        return True
    return False


def privleapd_invalid_ascii_test(test_data: str) -> bool:
    """
    Test how privleapd handles a comm client that sends well-formed messages
    with invalid ASCII contents.
    """

    bit_list: list[str] = test_data.split("|")
    assert len(bit_list) == 2
    by_uid: str = bit_list[0]
    idx: int = int(bit_list[1])
    user_id: str = username_uid_resolve(by_uid, "privleaptestone")

    if idx > len(PlTestData.invalid_ascii_list):
        return False
    comm_session: PrivleapSession = PrivleapSession(user_id)
    assert comm_session.backend_socket is not None
    comm_session.backend_socket.send(PlTestData.invalid_ascii_list[idx])
    try:
        _ = comm_session.get_msg()
    except Exception:
        ## This call will usually error out, we include it only so that we can
        ## wait for the server to fully process the invalid data we've sent it.
        pass
    comm_session.close_session()
    if compare_privleapd_stderr(
        PlTestData.invalid_ascii_lines_list[idx], False
    ):
        return True
    return False


def privleapd_control_msg_mismatch_test(bogus: str) -> bool:
    """
    Test how privleapd handles receiving a comm message on the control socket.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    assert control_session.backend_socket is not None
    # pylint: disable=protected-access
    control_session._PrivleapSession__send_msg(  # type: ignore [attr-defined]
        PrivleapCommClientSignalMsg("test-act-free")
    )
    control_session.close_session()
    if not compare_privleapd_stderr(
        PlTestData.privleapd_control_msg_mismatch_lines
    ):
        return False
    return True


def privleapd_comm_msg_mismatch_test(by_uid: str) -> bool:
    """
    Test how privleapd handles receiving a control message on the comm socket.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    comm_session: PrivleapSession = PrivleapSession(user_id)
    assert comm_session.backend_socket is not None
    # pylint: disable=protected-access
    comm_session._PrivleapSession__send_msg(  # type: ignore [attr-defined]
        PrivleapControlClientCreateMsg("wha")
    )
    comm_session.close_session()
    if not compare_privleapd_stderr(
        PlTestData.privleapd_comm_msg_mismatch_lines
    ):
        return False
    return True


def privleapd_send_random_garbage_test(by_uid: str) -> bool:
    """
    Test how privleapd handles a comm client that sends pseudorandom data.
    """

    user_id: str = username_uid_resolve(by_uid, "privleaptestone")
    discard_privleapd_stderr()
    comm_session: PrivleapSession = PrivleapSession(user_id)
    assert comm_session.backend_socket is not None
    with open("/dev/urandom", "rb") as rand_file:
        socket_send_raw_bytes(comm_session.backend_socket, rand_file.read(256))
    comm_session.close_session()
    if compare_privleapd_stderr(PlTestData.send_random_garbage_lines):
        return True
    return False


def privleapd_config_reload_test(warning_type: str) -> bool:
    """
    Reloads privleapd's configuration, expecting it to succeed.
    """

    extra_reload_config_lines: list[str] = []
    match warning_type:
        case "bad_ident":
            extra_reload_config_lines = (
                PlTestData.config_reload_bad_ident_lines
            )
        case "":
            pass
        case _:
            return False
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientReloadMsg())
    control_server_msg: PrivleapMsg = control_session.get_msg()
    if not isinstance(control_server_msg, PrivleapControlServerOkMsg):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(
        extra_reload_config_lines + PlTestData.config_reload_success_lines
    ):
        assert_success = False
    return assert_success


def privleapd_config_reload_fail_test(bogus: str) -> bool:
    """
    Reloads privleapd's configuration, expecting it to fail.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientReloadMsg())
    control_server_msg: PrivleapMsg = control_session.get_msg()
    if not isinstance(
        control_server_msg, PrivleapControlServerControlErrorMsg
    ):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(PlTestData.config_reload_failure_lines):
        assert_success = False
    return assert_success


def privleapd_config_reload_with_kick_test(bogus: str) -> bool:
    """
    Reloads privleapd's configuration, and checks if no-longer-allowed users
    were kicked in the process.
    """

    if bogus != "":
        return False
    discard_privleapd_stderr()
    assert_success: bool = True
    control_session: PrivleapSession = PrivleapSession(is_control_session=True)
    control_session.send_msg(PrivleapControlClientReloadMsg())
    control_server_msg: PrivleapMsg = control_session.get_msg()
    if not isinstance(control_server_msg, PrivleapControlServerOkMsg):
        logging.error(
            "privleapd returned unexpected message type: %s",
            type(control_server_msg),
        )
        assert_success = False
    if not compare_privleapd_stderr(
        PlTestData.config_reload_success_with_kick_lines
    ):
        assert_success = False
    return assert_success


def privleapd_multithreading_test_monitor() -> None:
    """
    Monitors the stderr from privleapd for unexpected lines, printing errors
    and setting a flag if an unexpected line is detected.
    """

    assert PlTestGlobal.privleapd_proc is not None
    assert PlTestGlobal.privleapd_proc.stderr is not None
    linebuf: str = ""
    while True:
        if PlTestGlobal.multithreading_test_monitor_stop:
            break
        while "\n" in linebuf:
            linebuf_parts: list[str] = linebuf.split("\n", maxsplit=1)
            linebuf = linebuf_parts[1]
            line: str = linebuf_parts[0]
            line = re.sub(
                "privleaptest(one|two|three|four|five|six|seven|eight|"
                + "nine|ten)",
                "XXX_USERNAME_XXX",
                line,
            )
            if line not in PlTestData.multithreading_test_set:
                logging.error(
                    "Unexpected stderr line from privleapd: '%s'", line
                )
                PlTestGlobal.multithreading_test_unexpected_stderr = True
            else:
                logging.info("Valid line '%s' received from privleapd", line)

        try:
            linebuf += PlTestGlobal.privleapd_proc.stderr.read()
        except Exception:
            ## Probably nothing to read from stderr yet.
            pass
        time.sleep(0.1)


# pylint: disable=consider-using-with
def privleapd_multithreading_test_worker(
    mode: str, user_id: str, by_uid: str
) -> subprocess.Popen[bytes]:
    """
    Calls leapctl or leaprun to do an action asynchronously.
    """

    user_name: str
    if by_uid == "by_uid":
        user_name = pwd.getpwuid(int(user_id)).pw_name
    else:
        user_name = user_id

    return_proc: subprocess.Popen[bytes]
    match mode:
        case "create":
            return_proc = subprocess.Popen(
                ["leapctl", "--create", user_id],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
        case "run":
            return_proc = subprocess.Popen(
                use_setpriv_maybe(
                    ["leaprun", "test-act-anyone"],
                    setpriv_user=user_name,
                ),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
        case "destroy":
            return_proc = subprocess.Popen(
                ["leapctl", "--destroy", user_id],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
        case _:
            raise ValueError(f"Unrecognized mode '{mode}'")
    return return_proc


## Splitting this up would reduce readability.
# pylint: disable=too-many-branches
def privleapd_multithreading_test(by_uid: str) -> bool:
    """
    Exercises privleapd's multithreading code.
    """

    discard_privleapd_stderr()

    PlTestGlobal.multithreading_test_monitor_stop = False
    proc_list: list[subprocess.Popen[bytes]] = []
    first_user_id_block = [
        "privleaptestone",
        "privleaptesttwo",
        "privleaptestthree",
        "privleaptestfour",
        "privleaptestfive",
    ]
    second_user_id_block = [
        "privleaptestsix",
        "privleaptestseven",
        "privleaptesteight",
        "privleaptestnine",
        "privleaptestten",
    ]
    if by_uid == "by_uid":
        for idx, user_id in enumerate(first_user_id_block):
            first_user_id_block[idx] = str(pwd.getpwnam(user_id).pw_uid)
        for idx, user_id in enumerate(second_user_id_block):
            second_user_id_block[idx] = str(pwd.getpwnam(user_id).pw_uid)
    monitor_thread: Thread = Thread(
        target=privleapd_multithreading_test_monitor,
    )
    monitor_thread.start()

    for user_id in first_user_id_block:
        proc_list.append(
            privleapd_multithreading_test_worker("create", user_id, by_uid)
        )
    for proc in proc_list:
        proc.communicate()
    proc_list.clear()

    for loop_idx in range(0, 20):
        for first_block_user_id, second_block_user_id in zip(
            first_user_id_block, second_user_id_block
        ):
            proc_list.append(
                privleapd_multithreading_test_worker(
                    "run", first_block_user_id, by_uid
                )
            )
            proc_list.append(
                privleapd_multithreading_test_worker(
                    "create", second_block_user_id, by_uid
                )
            )
        for proc in proc_list:
            proc.communicate()
        proc_list.clear()
        logging.info(
            "Multithreading test, part 1 of iteration %s done", loop_idx + 1
        )

        for first_block_user_id, second_block_user_id in zip(
            first_user_id_block, second_user_id_block
        ):
            proc_list.append(
                privleapd_multithreading_test_worker(
                    "destroy", first_block_user_id, by_uid
                )
            )
            proc_list.append(
                privleapd_multithreading_test_worker(
                    "run", second_block_user_id, by_uid
                )
            )
        for proc in proc_list:
            proc.communicate()
        proc_list.clear()
        logging.info(
            "Multithreading test, part 2 of iteration %s done", loop_idx + 1
        )

        for first_block_user_id, second_block_user_id in zip(
            first_user_id_block, second_user_id_block
        ):
            proc_list.append(
                privleapd_multithreading_test_worker(
                    "create", first_block_user_id, by_uid
                )
            )
            proc_list.append(
                privleapd_multithreading_test_worker(
                    "destroy", second_block_user_id, by_uid
                )
            )
        for proc in proc_list:
            proc.communicate()
        proc_list.clear()
        logging.info(
            "Multithreading test, part 3 of iteration %s done", loop_idx + 1
        )

    for user_id in first_user_id_block:
        proc_list.append(
            privleapd_multithreading_test_worker("destroy", user_id, by_uid)
        )
    for proc in proc_list:
        proc.communicate()
    proc_list.clear()

    time.sleep(0.5)
    PlTestGlobal.multithreading_test_monitor_stop = True
    time.sleep(0.5)

    if PlTestGlobal.multithreading_test_unexpected_stderr:
        return False
    return True


# pylint: disable=too-many-arguments, too-many-positional-arguments
def privleapd_assert_command(
    command_data: list[str],
    exit_code: int,
    setpriv_user: str | None = None,
    setpriv_group: str | None = None,
    stdout_data: bytes = b"",
    stderr_data: bytes = b"",
) -> None:
    """
    Runs a command for leaprun tests, testing the output against expected values
    and recording the result as a passed or failed assertion.
    """

    global privleapd_asserts_passed
    global privleapd_asserts_failed
    if assert_command_result(
        command_data, exit_code, setpriv_user, setpriv_group, stdout_data, stderr_data
    ):
        logging.info("Assert passed: %s", command_data)
        privleapd_asserts_passed += 1
    else:
        logging.error("Assert failed: %s", command_data)
        privleapd_asserts_failed += 1
        PlTestGlobal.all_asserts_passed = False


def privleapd_assert_function(
    target_function: Callable[[str], bool], func_arg: str, assert_name: str
) -> None:
    """
    Runs a function that returns a boolean, passing the given string argument.
    Records the result as a passed or failed assertion.
    """

    global privleapd_asserts_passed
    global privleapd_asserts_failed
    if target_function(func_arg):
        logging.info("Assert passed: %s", assert_name)
        privleapd_asserts_passed += 1
    else:
        logging.error("Assert failed: %s", assert_name)
        privleapd_asserts_failed += 1
        PlTestGlobal.all_asserts_passed = False


# pylint: disable=too-many-statements
def run_privleapd_tests() -> None:
    """
    Runs all tests on the privleapd executable.
    """

    privleaptestone_uid_str: str = str(pwd.getpwnam("privleaptestone").pw_uid)
    privleaptesttwo_uid_str: str = str(pwd.getpwnam("privleaptesttwo").pw_uid)
    privleaptestthree_uid_str: str = str(
        pwd.getpwnam("privleaptestthree").pw_uid
    )

    ## ---
    start_privleapd_subprocess([])
    privleapd_assert_function(
        privleapd_check_persistent_users_test,
        "",
        "Ensure all configured persistent users have comm sockets",
    )
    ## ---
    privleapd_assert_command(
        ["/usr/bin/privleapd"],
        exit_code=1,
        stderr_data=PlTestData.privleapd_verify_not_running_twice_fail,
    )
    ## ---
    stop_privleapd_subprocess()
    privleapd_assert_command(
        ["/usr/bin/privleapd"],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.privleapd_ensure_running_as_root_fail,
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "bad_name_file",
        "Write config file that privleapd will ignore",
    )
    start_privleapd_subprocess(
        [],
        allow_error_output=True,
        expected_error_output=PlTestData.invalid_config_file_name_lines,
    )
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    privleapd_assert_command(
        [
            "leaprun",
            "test-act-invalid",
        ],
        exit_code=1,
        setpriv_user="privleaptestone",
        stderr_data=PlTestData.test_act_invalid_unauthorized,
    )
    privleapd_assert_function(
        try_remove_config_file,
        "bad_name_file",
        "Remove privleapd-ignored config file",
    )
    ## ---
    stop_privleapd_subprocess()
    privleapd_assert_function(
        write_new_config_file,
        "crash_config_file",
        "Write config file with invalid contents",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "bad_config_file",
        "Test privleapd behavior with bad config file",
    )
    ## ---
    privleapd_assert_function(
        privleapd_bad_config_file_check_test,
        "",
        "Test privleapd behavior when checking bad config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "crash_config_file",
        "Remove config file with invalid contents",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "duplicate_action_config_file",
        "Write config file with duplicate action name",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "duplicate_action_config_file",
        "Test privleapd behavior with duplicate action config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "duplicate_action_config_file",
        "Remove config file with duplicate action name",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "wrongorder_config_file",
        "Write config file with badly ordered contents",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "wrongorder_config_file",
        "Test privleapd behavior with badly ordered config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "wrongorder_config_file",
        "Remove config file with badly ordered contents",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "duplicate_keys_config_file",
        "Write config file with duplicate keys",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "duplicate_keys_config_file",
        "Test privleapd behavior with duplicate keys config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "duplicate_keys_config_file",
        "Remove config file with duplicate keys",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "absent_command_directive_config_file",
        "Write config file with absent command directive",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "absent_command_directive_config_file",
        "Test privleapd behavior with absent command directive config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "absent_command_directive_config_file",
        "Remove config file with absent command directive",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "invalid_action_config_file",
        "Write config file with invalid action name",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "invalid_action_config_file",
        "Test privleapd behavior with invalid action name config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "invalid_action_config_file",
        "Remove config file with invalid action name",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "unrecognized_header_config_file",
        "Write config file with unrecognized header",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "unrecognized_header_config_file",
        "Test privleapd behavior with unrecognized header config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "unrecognized_header_config_file",
        "Remove config file with unrecognized header",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "missing_auth_config_file",
        "Write config file with missing auth data",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "missing_auth_config_file",
        "Test privleapd behavior with missing auth data config file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "missing_auth_config_file",
        "Remove config file with missing auth data",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "added_actions_config_file",
        "Write config file for insecure ownership test",
    )
    privleapd_assert_function(
        privleapd_set_insecure_owner,
        str(Path(PlTestGlobal.privleap_conf_dir, "added_actions.conf")),
        "Set insecure ownership on new config file",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "insecure_permissions_on_file",
        "Test privleapd behavior with config file with insecure ownership",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "added_actions_config_file",
        "Remove config file with insecure ownership",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "added_actions_config_file",
        "Write config file for insecure mode test",
    )
    privleapd_assert_function(
        privleapd_set_insecure_mode,
        str(Path(PlTestGlobal.privleap_conf_dir, "added_actions.conf")),
        "Set insecure mode on new config file",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "insecure_permissions_on_file",
        "Test privleapd behavior with config file with insecure mode",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "added_actions_config_file",
        "Remove config file with insecure ownership",
    )
    ## ---
    privleapd_assert_function(
        privleapd_set_insecure_owner,
        str(PlTestGlobal.privleap_conf_dir),
        "Make config directory ownership insecure",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "insecure_permissions_on_config_dir",
        "Test privleapd behavior with insecure config directory ownership",
    )
    privleapd_assert_function(
        privleapd_set_secure_owner,
        str(PlTestGlobal.privleap_conf_dir),
        "Make config directory ownership secure again",
    )
    ## ---
    privleapd_assert_function(
        privleapd_set_insecure_mode,
        str(PlTestGlobal.privleap_conf_dir),
        "Make config directory mode insecure",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "insecure_permissions_on_config_dir",
        "Test privleapd behavior with insecure config directory mode",
    )
    privleapd_assert_function(
        privleapd_set_secure_mode,
        str(PlTestGlobal.privleap_conf_dir),
        "Make config directory mode secure again",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "stream_stdin_bad_one_config_file",
        "Write config file with first bad StreamStdin variant",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "stream_stdin_bad_one_config_file",
        "Test privleapd behavior with first bad StreamStdin variant config "
        + "file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "stream_stdin_bad_one_config_file",
        "Remove config file with first bad StreamStdin variant",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "stream_stdin_bad_two_config_file",
        "Write config file with second bad StreamStdin variant",
    )
    privleapd_assert_function(
        privleapd_bad_config_file_test,
        "stream_stdin_bad_two_config_file",
        "Test privleapd behavior with second bad StreamStdin variant config "
        + "file",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "stream_stdin_bad_two_config_file",
        "Remove config file with second bad StreamStdin variant",
    )
    ## ---
    start_privleapd_subprocess([])
    privleapd_assert_function(
        privleapd_control_disconnect_test,
        "",
        "Test privleapd client instant disconnect on control socket",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_invalid_user_socket_test,
        "",
        "Test privleapd socket create request for nonexistent user",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_invalid_user_socket_test,
        "by_uid",
        "Test privleapd socket create request for nonexistent UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_invalid_user_socket_and_bail_test,
        "",
        "Test privleapd socket create request for nonexistent user with "
        "abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_invalid_user_socket_and_bail_test,
        "by_uid",
        "Test privleapd socket create request for nonexistent UID with "
        "abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_invalid_user_socket_test,
        "",
        "Test privleapd socket destroy request for nonexistent username",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_invalid_user_socket_test,
        "by_uid",
        "Test privleapd socket destroy request for nonexistent username",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_user_socket_by_uid_test,
        "",
        "Test privleapd socket create request for UID",
    )
    privleapd_assert_command(
        ["leapctl", "--destroy", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_destroyed,
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_user_socket_twice_test,
        "",
        "Test privleapd socket create request for existing user twice",
    )
    privleapd_assert_command(
        ["leapctl", "--destroy", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_destroyed,
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_user_socket_twice_test,
        "by_uid",
        "Test privleapd socket create request for existing UID twice",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_existing_user_socket_and_bail_test,
        "",
        "Test privleapd socket create request for user that already has a "
        "socket, with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_existing_user_socket_and_bail_test,
        "by_uid",
        "Test privleapd socket create request for UID that already has a "
        "socket, with abrupt disconnect",
    )
    ## ---
    privleapd_assert_command(
        ["leapctl", "--destroy", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_destroyed,
    )
    privleapd_assert_function(
        make_blocker_socket,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestone_uid_str,
            )
        ),
        "Make blocker socket for user privleaptestone",
    )
    privleapd_assert_function(
        privleapd_create_blocked_user_socket_test,
        "",
        "Test privleapd socket create request for user with blocked socket",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_blocked_user_socket_test,
        "by_uid",
        "Test privleapd socket create request for UID with blocked socket",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_blocked_user_socket_and_bail_test,
        "",
        "Test privleapd socket create request for user with blocked socket and "
        "abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_blocked_user_socket_and_bail_test,
        "by_uid",
        "Test privleapd socket create request for UID with blocked socket and "
        "abrupt disconnect",
    )
    privleapd_assert_function(
        try_remove_file,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestone_uid_str,
            )
        ),
        "Remove blocker socket for user privleaptestone",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_persistent_user_test,
        "",
        "Test privleapd socket destroy request for persistent user",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_persistent_user_test,
        "by_uid",
        "Test privleapd socket destroy request for persistent UID",
    )
    ## ---
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    privleapd_assert_function(
        privleapd_destroy_missing_user_socket_test,
        "",
        "Test privleapd socket destroy request for user with deleted socket",
    )
    ## ---
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    privleapd_assert_function(
        privleapd_destroy_missing_user_socket_test,
        "by_uid",
        "Test privleapd socket destroy request for UID with deleted socket",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_expected_disallowed_socket_test,
        "",
        "Test privleapd socket create request for expected disallowed user",
    )
    ## ---
    privleapd_assert_function(
        privleapd_create_expected_disallowed_socket_test,
        "by_uid",
        "Test privleapd socket create request for expected disallowed UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_user_socket_and_bail_test,
        "",
        "Test privleapd socket destroy request for existing user, with "
        "abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_user_socket_and_bail_test,
        "by_uid",
        "Test privleapd socket destroy request for existing UID, with "
        "abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_bad_user_socket_and_bail_test,
        "",
        "Test privleapd socket destroy request for existing user with no "
        "socket, with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_destroy_bad_user_socket_and_bail_test,
        "by_uid",
        "Test privleapd socket destroy request for existing UID with no "
        "socket, with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_invalid_control_message_test,
        "",
        "Test privleapd against an invalid control message",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_corrupted_control_message_test,
        "",
        "Test privleapd against a corrupted control message",
    )
    ## ---
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    privleapd_assert_function(
        privleapd_bail_comm_test,
        "",
        "Test privleapd comm session with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_bail_comm_test,
        "by_uid",
        "Test privleapd comm session with abrupt disconnect, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_invalid_comm_message_test,
        "",
        "Test privleapd against an invalid comm message",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_invalid_comm_message_test,
        "by_uid",
        "Test privleapd against an invalid comm message, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_nonexistent_signal_and_bail_test,
        "",
        "Test privleapd nonexistent action signal with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_nonexistent_signal_and_bail_test,
        "by_uid",
        "Test privleapd nonexistent action signal with abrupt disconnect, by "
        + "UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_userrestrict_signal_and_bail_test,
        "",
        "Test privleapd userrestrict signal with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_userrestrict_signal_and_bail_test,
        "by_uid",
        "Test privleapd userrestrict signal with abrupt disconnect, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_grouprestrict_signal_and_bail_test,
        "",
        "Test privleapd grouprestrict signal with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_grouprestrict_signal_and_bail_test,
        "by_uid",
        "Test privleapd grouprestrict signal with abrupt disconnect, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-invalid-bash",
        "Test privleapd's handling of invalid Bash in an action",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-invalid-bash",
        "Test privleapd's handling of invalid Bash in an action, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_valid_signal_and_bail_test,
        "",
        "Test privleapd valid signal with abrupt disconnect",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_valid_signal_and_bail_test,
        "by_uid",
        "Test privleapd valid signal with abrupt disconnect, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_allowed_action_access_check_test,
        "",
        "Test privleapd access check with allowed action",
    )
    ## ---
    privleapd_assert_function(
        privleapd_allowed_action_access_check_test,
        "by_uid",
        "Test privleapd access check with allowed action, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_disallowed_action_access_check_test,
        "",
        "Test privleapd access check with disallowed action",
    )
    ## ---
    privleapd_assert_function(
        privleapd_disallowed_action_access_check_test,
        "by_uid",
        "Test privleapd access check with disallowed action, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_leaprun_terminate_test,
        "",
        "Test privleapd response to leaprun terminate command",
    )
    ## ---
    privleapd_assert_function(
        privleapd_leaprun_echoback_and_terminate_test,
        "",
        "Test privleapd response to leaprun terminate command with echoback "
        + "action",
    )
    ## ---
    privleapd_assert_function(
        privleapd_terminate_sent_first_test,
        "",
        "Test privleapd response to terminate command being sent first",
    )
    ## ---
    privleapd_assert_function(
        privleapd_terminate_sent_first_test,
        "by_uid",
        "Test privleapd response to terminate command being sent first, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_random_garbage_test,
        "",
        "Test privleapd random garbage handling",
    )
    ## ---
    privleapd_assert_function(
        privleapd_send_random_garbage_test,
        "by_uid",
        "Test privleapd random garbage handling, by UID",
    )
    ## ---
    for i in range(0, len(PlTestData.invalid_ascii_list)):
        privleapd_assert_function(
            privleapd_invalid_ascii_test,
            f"|{i}",
            f"Test privleapd invalid ASCII handling (iteration {i+1})",
        )
        privleapd_assert_function(
            privleapd_invalid_ascii_test,
            f"by_uid|{i}",
            f"Test privleapd invalid ASCII handling (iteration {i+1}), by UID",
        )
    ## ---
    privleapd_assert_function(
        privleapd_control_msg_mismatch_test,
        "",
        "Test privleapd control message mismatch handling",
    )
    ## ---
    privleapd_assert_function(
        privleapd_comm_msg_mismatch_test,
        "",
        "Test privleapd comm message mismatch handling",
    )
    ## ---
    privleapd_assert_function(
        privleapd_comm_msg_mismatch_test,
        "by_uid",
        "Test privleapd comm message mismatch handling, by UID",
    )
    ## ---
    privleapd_assert_command(["/usr/bin/privleapd", "-C"], exit_code=0)
    ## ---
    privleapd_assert_command(
        ["/usr/bin/privleapd", "--help"],
        exit_code=0,
        stderr_data=PlTestData.privleapd_help,
    )
    ## ---
    privleapd_assert_command(
        ["/usr/bin/privleapd", "-z"],
        exit_code=1,
        stderr_data=PlTestData.privleapd_unrecognized_argument,
    )
    ## ---
    privleapd_assert_command(
        ["/usr/bin/privleapd", "\x1b[31mHi\x1b[m"],
        exit_code=1,
        stderr_data=PlTestData.privleapd_unrecognized_argument_escape,
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "added_actions_config_file",
        "Write config file with added actions",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload, adding actions",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-added1-success",
        "Test privleapd when running a new signal after config reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-added1-success",
        "Test privleapd when running a new signal after config reload, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-added2-success",
        "Test privleapd when running another new signal after config reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-added2-success",
        "Test privleapd when running another new signal after config reload, "
        + "by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-userpermit",
        "Test privleapd when running old signal after config reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-userpermit",
        "Test privleapd when running old signal after config reload, by UID",
    )
    ## ---
    privleapd_assert_function(
        try_remove_config_file,
        "added_actions_config_file",
        "Remove added actions config file",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload, removing actions",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-added1-failure",
        "Test privleapd when failing to run a new signal after config reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-added1-failure",
        "Test privleapd when failing to run a new signal after config reload, "
        + "by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-added2-failure",
        "Test privleapd when failing to run another new signal after config "
        + "reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-added2-failure",
        "Test privleapd when failing to run another new signal after config "
        + "reload, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-userpermit",
        "Test privleapd when running old signal after config reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-userpermit",
        "Test privleapd when running old signal after config reload, by UID",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "added_actions_bad_config_file",
        "Write bad config file with added actions",
    )
    privleapd_assert_function(
        privleapd_config_reload_fail_test,
        "",
        "Test privleapd restartless config reload, invalid config",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-added1-failure",
        "Test privleapd when failing to run a new signal after config reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-added1-failure",
        "Test privleapd when failing to run a new signal after config reload, "
        + "by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-added2-failure",
        "Test privleapd when failing to run another new signal after config "
        + "reload",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-added2-failure",
        "Test privleapd when failing to run another new signal after config "
        + "reload, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-userpermit",
        "Test privleapd when running old signal after config reload",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-userpermit",
        "Test privleapd when running old signal after config reload, by UID",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "added_actions_bad_config_file",
        "Remove bad added actions config file",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "bad_target_ident_config_file",
        "Write config file with bad target identities",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "bad_ident",
        "Reload config with bad target identities",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-bad-target-user",
        "Test privleapd when running bad user signal from bad identity config "
        + "file",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-bad-target-user",
        "Test privleapd when running bad user signal from bad identity config "
        + "file, by UID",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-bad-target-group",
        "Test privleapd when running bad group signal from bad identity "
        + "config file",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-bad-target-group",
        "Test privleapd when running bad group signal from bad identity "
        + "config file, by UID",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "bad_target_ident_config_file",
        "Remove bad target identities config file",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Reload config without bad target identities",
    )
    ## ---
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptesttwo"],
        exit_code=0,
        stdout_data=PlTestData.privleaptesttwo_socket_created,
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-privleap-grouppermit-privleaptesttwo-success",
        "Test privleapd action run with allowed user privleaptesttwo",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-privleap-grouppermit-privleaptesttwo-success",
        "Test privleapd action run with allowed user privleaptesttwo, by UID",
    )
    privleapd_assert_command(
        ["usermod", "-r", "-G", "privleap", "privleaptesttwo"],
        exit_code=0,
        stdout_data=b"",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-privleap-grouppermit-privleaptesttwo-kick",
        "Test privleapd action run with no longer allowed user privleaptesttwo",
    )
    privleapd_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptesttwo_uid_str,
            )
        ),
        "Test privleaptesttwo socket no longer exists",
    )
    ## ---
    privleapd_assert_command(
        ["usermod", "-a", "-G", "privleap", "privleaptesttwo"],
        exit_code=0,
        stdout_data=b"",
    )
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptesttwo"],
        exit_code=0,
        stdout_data=PlTestData.privleaptesttwo_socket_created,
    )
    privleapd_assert_command(
        ["usermod", "-r", "-G", "privleap", "privleaptesttwo"],
        exit_code=0,
        stdout_data=b"",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-privleap-grouppermit-privleaptesttwo-kick",
        "Test privleapd action run with no longer allowed user "
        + "privleaptesttwo, by UID",
    )
    privleapd_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptesttwo_uid_str,
            )
        ),
        "Test privleaptesttwo socket no longer exists",
    )
    ## ---
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptesttwo"],
        exit_code=2,
        stderr_data=PlTestData.privleaptesttwo_socket_not_permitted,
    )
    privleapd_assert_command(
        ["usermod", "-a", "-G", "privleap", "privleaptesttwo"],
        exit_code=0,
        stdout_data=b"",
    )
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptesttwo"],
        exit_code=0,
        stdout_data=PlTestData.privleaptesttwo_socket_created,
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-privleap-grouppermit-privleaptesttwo-success",
        "Test privleapd action run with allowed user privleaptesttwo",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-privleap-grouppermit-privleaptesttwo-success",
        "Test privleapd action run with allowed user privleaptesttwo, by UID",
    )
    ## ---
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptestthree"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestthree_socket_created,
    )
    privleapd_assert_command(
        ["usermod", "-r", "-G", "privleap", "privleaptesttwo"],
        exit_code=0,
        stdout_data=b"",
    )
    privleapd_assert_command(
        ["usermod", "-r", "-G", "privleap", "privleaptestthree"],
        exit_code=0,
        stdout_data=b"",
    )
    privleapd_assert_function(
        privleapd_config_reload_with_kick_test,
        "",
        "Test privleapd config reload with multiple no-longer-allowed users",
    )
    privleapd_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptesttwo_uid_str,
            )
        ),
        "Test privleaptesttwo socket no longer exists",
    )
    privleapd_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestthree_uid_str,
            )
        ),
        "Test privleaptestthree socket no longer exists",
    )
    ## We don't add privleap group membership back to the #2 and #3 accounts
    ## yet since we need them to be missing that membership for the next test.
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "new_persistent_users_config_file",
        "Write config file with new persistent users",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload with new persistent users",
    )
    privleapd_assert_function(
        test_if_path_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptesttwo_uid_str,
            )
        ),
        "Ensure privleaptesttwo user socket exists",
    )
    privleapd_assert_function(
        test_if_path_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestthree_uid_str,
            )
        ),
        "Ensure privleaptestthree user socket exists",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "new_persistent_users_config_file",
        "Remove config file with new persistent users",
    )
    privleapd_assert_function(
        privleapd_config_reload_with_kick_test,
        "",
        "Test privleapd config reload with removed persistent users",
    )
    privleapd_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptesttwo_uid_str,
            )
        ),
        "Test privleaptesttwo socket no longer exists",
    )
    privleapd_assert_function(
        test_if_path_not_exists,
        str(
            Path(
                PlTestGlobal.privleap_state_dir,
                "comm",
                privleaptestthree_uid_str,
            )
        ),
        "Test privleaptestthree socket no longer exists",
    )
    privleapd_assert_command(
        ["usermod", "-a", "-G", "privleap", "privleaptesttwo"],
        exit_code=0,
        stdout_data=b"",
    )
    privleapd_assert_command(
        ["usermod", "-a", "-G", "privleap", "privleaptestthree"],
        exit_code=0,
        stdout_data=b"",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "nonexistent_restrict_config_file",
        "Write config file with nonexistent authorized user",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd config reload with nonexistent restrict config",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-nonexistent-restrict",
        "Test nonexistent authorized user action",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-nonexistent-restrict",
        "Test nonexistent authorized user action, by UID",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "nonexistent_restrict_config_file",
        "Remove nonexistent authorized user config file",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd config reload with nonexistent restrict config "
        "removed",
    )
    ## ---
    stop_privleapd_subprocess()
    privleapd_assert_function(
        try_remove_dir,
        "/usr/local/etc/privleap/conf.d",
        "Remove system-local configuration directory",
    )
    start_privleapd_subprocess(
        [],
        allow_error_output=True,
        expected_error_output=PlTestData.missing_local_config_dir_lines,
    )
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    privleapd_assert_command(
        [
            "leaprun",
            "test-act-free",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
        stdout_data=b"test-act-free\n",
    )
    privleapd_assert_function(
        try_create_dir,
        "/usr/local/etc/privleap/conf.d",
        "Re-create system-local configuration directory",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "deploy_local_config_file",
        "Write config file in deployment-local config dir",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload with deploy-local config",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-deploy-local",
        "Test deploy local action",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-deploy-local",
        "Test deploy local action, by UID",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "deploy_local_config_file",
        "Remove config-file in deploy-local config dir",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload, no deploy-local config",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "system_local_config_file",
        "Write config file in system-local config dir",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload with system-local config",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "|test-act-system-local",
        "Test system local action",
    )
    privleapd_assert_function(
        privleapd_check_signal_response_test,
        "by_uid|test-act-system-local",
        "Test system local action, by UID",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "system_local_config_file",
        "Remove config file in system-local config dir",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload, no system-local config",
    )
    ## ---
    privleapd_assert_function(
        write_new_config_file,
        "stream_stdin_good_config_file",
        "Write config file with good StreamStdin variants",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload with good StreamStdin "
        + "variant config",
    )
    privleapd_assert_function(
        try_remove_config_file,
        "stream_stdin_good_config_file",
        "Remove config file with good StreamStdin variants",
    )
    privleapd_assert_function(
        privleapd_config_reload_test,
        "",
        "Test privleapd restartless config reload without good StreamStdin "
        + "variant config",
    )
    ## ---
    privleapd_assert_function(
        privleapd_signal_then_access_check_test,
        "",
        "Test privleapd response to SIGNAL then ACCESS_CHECK",
    )
    ## ---
    privleapd_assert_function(
        privleapd_signal_then_access_check_test,
        "by_uid",
        "Test privleapd response to SIGNAL then ACCESS_CHECK, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdin_flood_test,
        "",
        "Test privleapd response to stdin flood",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdin_flood_test,
        "by_uid",
        "Test privleapd response to stdin flood, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdin_done_twice_test,
        "",
        "Test privleapd response to two STDIN_DONE messages",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdin_done_twice_test,
        "by_uid",
        "Test privleapd response to two STDIN_DONE messages, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdin_after_stdin_done_test,
        "",
        "Test privleapd response to STDIN message after STDIN_DONE message",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdin_after_stdin_done_test,
        "by_uid",
        "Test privleapd response to STDIN message after STDIN_DONE message, "
        + "by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_cat_root_partial_test,
        "",
        "Test privleapd handling of action voluntarily closing stdin",
    )
    ## ---
    privleapd_assert_function(
        privleapd_cat_root_partial_test,
        "by_uid",
        "Test privleapd handling of action voluntarily closing stdin, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_early_stdin_close_test,
        "",
        "Test privleapd handling of early stdin close",
    )
    ## ---
    privleapd_assert_function(
        privleapd_early_stdin_close_test,
        "by_uid",
        "Test privleapd handling of early stdin close, by UID",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdio_multi_flood_test,
        "",
        "Test privleapd handling of bidirectional stdio flood",
    )
    ## ---
    privleapd_assert_function(
        privleapd_stdio_multi_flood_test,
        "by_uid",
        "Test privleapd handling of bidirectional stdio flood, by UID",
    )
    ## ---
    privleapd_assert_command(
        [
            "bash",
            "-c",
            "leaprun test-act-interrupt & sleep 1; disown; exit 0",
        ],
        exit_code=0,
        setpriv_user="privleaptestone",
    )
    privleapd_assert_command(
        ["leapctl", "--destroy", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_destroyed,
    )
    time.sleep(0.1)
    privleapd_assert_function(
        test_if_path_exists,
        "/test-act-interrupt",
        "Test privleapd action termination upon comm socket destruction",
    )
    privleapd_assert_function(
        try_remove_file,
        "/test-act-interrupt",
        "Remove flag file left by test-act-interrupt",
    )
    ## ---
    privleapd_assert_function(
        privleapd_multithreading_test,
        "",
        "Test privleapd multithreading code",
    )
    ## ---
    privleapd_assert_function(
        privleapd_multithreading_test,
        "by_uid",
        "Test privleapd multithreading code, using UIDs",
    )
    privleapd_assert_command(
        ["leapctl", "--create", "privleaptestone"],
        exit_code=0,
        stdout_data=PlTestData.privleaptestone_socket_created,
    )
    ## ---

    logging.info(
        "privleapd passed asserts: %s, failed asserts: %s",
        privleapd_asserts_passed,
        privleapd_asserts_failed,
    )


def print_test_header() -> None:
    """
    Indicates where in the logs a test started at.
    """

    logging.info(
        """
-------------------------------------
|        BEGIN PRIVLEAP TEST        |
-------------------------------------
"""
    )


def print_result_summary() -> None:
    """
    Prints a summary of the test results via the logging mechanism.
    """

    logging.info(
        """
-------------------------------------
|            TEST SUMMARY           |
-------------------------------------

| Component | Asserts | Pass | Fail |
| --------- | ------- | ---- | ---- |
| leapctl   | %7d | %4d | %4d |
| leaprun   | %7d | %4d | %4d |
| privleapd | %7d | %4d | %4d |

-------------------------------------
|         END PRIVLEAP TEST         |
-------------------------------------
""",
        leapctl_asserts_failed + leapctl_asserts_passed,
        leapctl_asserts_passed,
        leapctl_asserts_failed,
        leaprun_asserts_failed + leaprun_asserts_passed,
        leaprun_asserts_passed,
        leaprun_asserts_failed,
        privleapd_asserts_failed + privleapd_asserts_passed,
        privleapd_asserts_passed,
        privleapd_asserts_failed,
    )


def main() -> NoReturn:
    """
    Main function.
    """

    logging.basicConfig(
        format="%(funcName)s: %(levelname)s: %(message)s", level=logging.INFO
    )
    print_test_header()

    ## Prevent service conflicts when running the tests under QEMU.
    subprocess.run(
        ["systemctl", "stop", "privleapd.service"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["systemctl", "mask", "privleapd.service"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    components_to_test: list[str] = sys.argv[1:]
    valid_components: set[str] = {"leapctl", "leaprun", "privleapd"}
    unknown_components: list[str] = [
        comp for comp in components_to_test if comp not in valid_components
    ]
    if len(components_to_test) == 0:
        logging.error("No components to test provided!")
    elif len(unknown_components) > 0:
        logging.error(
            "Unknown components to test '%s' were provided!",
            " ".join(components_to_test),
        )
        sys.exit(2)

    ensure_running_as_root()
    for setup_account_name in [
        "privleaptestone",
        "privleaptesttwo",
        "privleaptestthree",
        "privleaptestfour",
        "privleaptestfive",
        "privleaptestsix",
        "privleaptestseven",
        "privleaptesteight",
        "privleaptestnine",
        "privleaptestten",
    ]:
        setup_test_account(
            setup_account_name, Path(f"/home/{setup_account_name}")
        )
    erase_old_privleap_config()
    write_privleap_test_config()

    if "leapctl" in components_to_test:
        run_leapctl_tests()
    if "leaprun" in components_to_test:
        run_leaprun_tests()
    if "privleapd" in components_to_test:
        run_privleapd_tests()

    stop_privleapd_subprocess()
    print_result_summary()
    if PlTestGlobal.all_asserts_passed:
        sys.exit(0)
    else:
        sys.exit(1)
