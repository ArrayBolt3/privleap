#!/usr/bin/python3 -Bsu

## Copyright (C) 2025 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=too-few-public-methods, too-many-lines, broad-exception-caught

"""
privleap.py - Backend library for privleap clients and servers.
"""

import socket
import os
import stat
import pwd
import grp
import re
import logging
from pathlib import Path
from typing import Tuple, TypeAlias
from enum import Enum


## All privleap-related tools should use the same log output format.
logging.basicConfig(
    format="%(funcName)s: %(levelname)s: %(message)s", level=logging.INFO
)


class PrivleapSocketType(Enum):
    """
    Enum for defining socket type.
    """

    CONTROL = 1
    COMMUNICATION = 2


class PrivleapValidateType(Enum):
    """
    Enum for selecting what kind of value to validate, used by
    PrivleapCommon.parse_config_file().
    """

    USER_GROUP_NAME = 1
    USER_GROUP_UID = 2
    CONFIG_FILE = 3
    SIGNAL_NAME = 4


class PrivleapConfigSection(Enum):
    """
    Enum for internal use by the config file parser. Specifies what type of
    section the parser is currently in.
    """

    ACTION = 1
    PERSISTENT_USERS = 2
    ALLOWED_USERS = 3
    EXPECTED_DISALLOWED_USERS = 4
    NONE = 5


class PrivleapMsg:
    """
    Base class for all message classes.
    """

    name: str = ""

    def get_arg_count_lower_bound_chr(self) -> str:
        """
        Gets the arg count lower bound character for this message.
        """

        return PrivleapCommon.int_to_msg_arg_count(
            PrivleapCommon.msg_arg_blob_data[self.name][0]
        )

    def serialize(self) -> bytes:
        """
        Outputs raw bytes for message.
        """

        ## Technically, a 0 could be used instead of a function call to get the
        ## argument count lower bound. However, by using the function call, if
        ## a message supports mandatory arguments, but fails to implement a
        ## serialize handler, this handler will generate an invalid message
        ## which will cause the recipient to throw an error. Thus this aids
        ## debugging.
        return (f"{self.name} {self.get_arg_count_lower_bound_chr()}").encode(
            "utf-8"
        )


class PrivleapControlClientCreateMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Requests creation of a comm socket for a specified user.
    """

    name = "CREATE"

    def __init__(self, user_id: str):
        if not PrivleapCommon.validate_id(
            user_id, PrivleapValidateType.USER_GROUP_NAME
        ) and not PrivleapCommon.validate_id(
            user_id, PrivleapValidateType.USER_GROUP_UID
        ):
            raise ValueError("Specified username/UID is invalid.")
        self.user_id: str = user_id

    def serialize(self) -> bytes:
        return (
            f"{self.name} {self.get_arg_count_lower_bound_chr()} "
            + f"{self.user_id}"
        ).encode("utf-8")


class PrivleapControlClientDestroyMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Requests destruction of a previously created comm socket for a specified
    user.
    """

    name = "DESTROY"

    def __init__(self, user_id: str):
        if not PrivleapCommon.validate_id(
            user_id, PrivleapValidateType.USER_GROUP_NAME
        ) and not PrivleapCommon.validate_id(
            user_id, PrivleapValidateType.USER_GROUP_UID
        ):
            raise ValueError("Specified username/UID is invalid.")
        self.user_id: str = user_id

    def serialize(self) -> bytes:
        return (
            f"{self.name} {self.get_arg_count_lower_bound_chr()} "
            + f"{self.user_id}"
        ).encode("utf-8")


class PrivleapControlClientReloadMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Requests a configuration reload.
    """

    name = "RELOAD"


class PrivleapControlServerOkMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested control operation was successful.
    """

    name = "OK"


class PrivleapControlServerControlErrorMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested control operation failed.
    """

    name = "CONTROL_ERROR"


class PrivleapControlServerExistsMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested creation operation specified a user that
    already has a comm socket.
    """

    name = "EXISTS"


class PrivleapControlServerNouserMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested destruction operation specified a user that
    does not have a comm socket.
    """

    name = "NOUSER"


class PrivleapControlServerPersistentUserMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested destruction operation specified a user that
    is configured as persistent, and thus cannot have their comm socket
    destroyed.
    """

    name = "PERSISTENT_USER"


class PrivleapControlServerDisallowedUserMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested creation operation specified a user that is
    not configured as allowed, and thus cannot have a comm socket created
    for them.
    """

    name = "DISALLOWED_USER"


class PrivleapControlServerExpectedDisallowedUserMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested creation operation specified a user that is
    configured as disallowed and expected. The user thus cannot have a comm
    socket created for them, but the client should take into account that its
    request was expected and indicate this to the user as appropriate.
    """

    name = "EXPECTED_DISALLOWED_USER"


class PrivleapCommClientSignalMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Requests triggering the action whose name matches the signal name.
    """

    name = "SIGNAL"

    def __init__(
        self, signal_name: str, skip_signal_name_validate: bool = False
    ):
        if not skip_signal_name_validate:
            if not PrivleapCommon.validate_id(
                signal_name, PrivleapValidateType.SIGNAL_NAME
            ):
                raise ValueError("Specified signal name is invalid.")
        self.signal_name: str = signal_name

    def serialize(self) -> bytes:
        return (
            f"{self.name} {self.get_arg_count_lower_bound_chr()} "
            + f"{self.signal_name}"
        ).encode("utf-8")


class PrivleapCommClientAccessCheckMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Queries the server to see if the client is authorized to trigger the
    named actions.
    """

    name = "ACCESS_CHECK"

    def __init__(
        self,
        signal_name_list: list[str],
        skip_signal_name_validate: bool = False,
    ):
        self.signal_name_list_len: int = len(signal_name_list)
        if self.signal_name_list_len > 63:
            raise ValueError("Cannot specify more than 63 signals.")
        if self.signal_name_list_len < 1:
            raise ValueError("Must specify at least one signal.")
        if not skip_signal_name_validate:
            for signal_name in signal_name_list:
                if not PrivleapCommon.validate_id(
                    signal_name, PrivleapValidateType.SIGNAL_NAME
                ):
                    raise ValueError(
                        f"Signal name '{signal_name}' is invalid."
                    )
        self.signal_name_list: list[str] = signal_name_list

    def serialize(self) -> bytes:
        arg_count_chr: str = PrivleapCommon.int_to_msg_arg_count(
            self.signal_name_list_len
        )
        return (
            f"{self.name} {arg_count_chr} "
            + f"{" ".join(self.signal_name_list)}"
        ).encode("utf-8")


class PrivleapCommClientTerminateMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Instructs the server to terminate the action previously triggered by the
    client.
    """

    name = "TERMINATE"


class PrivleapCommClientStdinMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Sends stdin contents from the client to the running action.
    """

    name = "STDIN"

    def __init__(self, stdin_bytes: bytes):
        self.stdin_bytes: bytes = stdin_bytes

    def serialize(self) -> bytes:
        return (f"{self.name} {self.get_arg_count_lower_bound_chr()} ").encode(
            "utf-8"
        ) + self.stdin_bytes


class PrivleapCommClientStdinEndMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from client to server.

    Informs the server that no more stdin data will be sent.
    """

    name = "STDIN_END"


class PrivleapCommServerTriggerMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested action has been triggered.
    """

    name = "TRIGGER"


class PrivleapCommServerTriggerErrorMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the user was authorized to run the requested action, but
    launching the action failed.
    """

    name = "TRIGGER_ERROR"


class PrivleapCommServerResultStdoutMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Provides stdout data from the triggered action to the client.
    """

    name = "RESULT_STDOUT"

    def __init__(self, stdout_bytes: bytes):
        self.stdout_bytes: bytes = stdout_bytes

    def serialize(self) -> bytes:
        return (f"{self.name} {self.get_arg_count_lower_bound_chr()} ").encode(
            "utf-8"
        ) + self.stdout_bytes


class PrivleapCommServerResultStderrMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Provides stderr data from the triggered action to the client.
    """

    name = "RESULT_STDERR"

    def __init__(self, stderr_bytes: bytes):
        self.stderr_bytes: bytes = stderr_bytes

    def serialize(self) -> bytes:
        return (f"{self.name} {self.get_arg_count_lower_bound_chr()} ").encode(
            "utf-8"
        ) + self.stderr_bytes


class PrivleapCommServerResultExitcodeMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the requested action has completed, and exited with the
    specified exit code.
    """

    name = "RESULT_EXITCODE"

    def __init__(self, exit_code: int):
        ## TODO: Consider bounding this to be between 0 and 255 inclusive.
        self.exit_code: int = exit_code

    def serialize(self) -> bytes:
        return (
            f"{self.name} {self.get_arg_count_lower_bound_chr()} "
            + f"{str(self.exit_code)}"
        ).encode("utf-8")


class PrivleapCommServerStdinFullMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Warns the client that the action's stdin is blocked and the client will be
    killed if it sends too much more data until the block clears.
    """

    name = "STDIN_FULL"


class PrivleapCommServerStdinFreeMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Informs the client that the action's stdin is no longer blocked.
    """

    name = "STDIN_FREE"


class PrivleapCommServerAuthorizedMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the user is authorized to run the specified actions.
    """

    name = "AUTHORIZED"

    def __init__(
        self,
        signal_name_list: list[str],
        skip_signal_name_validate: bool = False,
    ):
        self.signal_name_list_len: int = len(signal_name_list)
        if self.signal_name_list_len > 63:
            raise ValueError("Cannot specify more than 63 signals.")
        if self.signal_name_list_len < 1:
            raise ValueError("Must specify at least one signal.")
        if not skip_signal_name_validate:
            for signal_name in signal_name_list:
                if not PrivleapCommon.validate_id(
                    signal_name, PrivleapValidateType.SIGNAL_NAME
                ):
                    raise ValueError(
                        f"Signal name '{signal_name}' is invalid."
                    )
        self.signal_name_list: list[str] = signal_name_list

    def serialize(self) -> bytes:
        arg_count_chr: str = PrivleapCommon.int_to_msg_arg_count(
            self.signal_name_list_len
        )
        return (
            f"{self.name} "
            + f"{arg_count_chr} "
            + f"{" ".join(self.signal_name_list)}"
        ).encode("utf-8")


class PrivleapCommServerUnauthorizedMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the user is not authorized to run the requested actions. It
    is possible each named action doesn't exist, although this is not
    communicated clearly to the client for security reasons.
    """

    name = "UNAUTHORIZED"

    def __init__(
        self,
        signal_name_list: list[str],
        skip_signal_name_validate: bool = False,
    ):
        self.signal_name_list_len: int = len(signal_name_list)
        if self.signal_name_list_len > 63:
            raise ValueError("Cannot specify more than 63 signals.")
        if self.signal_name_list_len < 1:
            raise ValueError("Must specify at least one signal.")
        if not skip_signal_name_validate:
            for signal_name in signal_name_list:
                if not PrivleapCommon.validate_id(
                    signal_name, PrivleapValidateType.SIGNAL_NAME
                ):
                    raise ValueError(
                        f"Signal name '{signal_name}' is invalid."
                    )
        self.signal_name_list: list[str] = signal_name_list

    def serialize(self) -> bytes:
        arg_count_chr: str = PrivleapCommon.int_to_msg_arg_count(
            self.signal_name_list_len
        )
        return (
            f"{self.name} "
            + f"{arg_count_chr} "
            + f"{" ".join(self.signal_name_list)}"
        ).encode("utf-8")


class PrivleapCommServerAccessCheckResultsEndMsg(PrivleapMsg):
    """
    Privleap message.

    Sent from server to client.

    Indicates that the the server is done sending the results of an
    ACCESS_CHECK query.
    """

    name = "ACCESS_CHECK_RESULTS_END"


class PrivleapSession:
    """
    A connection between a privleap server and client. Used to pass privleap
    messages back and forth.
    """

    def __init__(
        self,
        session_info: str | int | socket.socket | None = None,
        user_id: str | int | None = None,
        is_control_session: bool = False,
    ):
        ## If session_info is a str or int, it is the username or UID of the
        ## comm socket to connect to.
        ##
        ## If session_info is a socket, it is the underlying socket of a
        ## received connection on the server.
        ##
        ## If session_info is None, it is because a client is connecting to the
        ## control socket, and no UID is relevant.
        ##
        ## The user_id argument is necessary to keep track of what UID a
        ## received connection belongs to on the server side.

        self.user_uid: int | None = None
        self.backend_socket: socket.socket | None = None
        self.is_control_session: bool = False
        self.is_server_side: bool = False
        self.is_session_open: bool = False

        if isinstance(session_info, (int, str)) or session_info is None:
            if user_id is not None:
                raise ValueError("user_id cannot be passed if session_info is")

            if is_control_session:
                socket_path: Path = PrivleapCommon.control_path
            else:
                if session_info is None:
                    raise ValueError(
                        "session_info cannot be type 'None' if "
                        "creating a comm session."
                    )
                session_info_struct: pwd.struct_passwd | None = (
                    PrivleapCommon.normalize_user_id(session_info)
                )
                if session_info_struct is None:
                    raise ValueError(
                        f"Account '{session_info}' does not exist."
                    )

                self.user_uid = session_info_struct.pw_uid
                socket_path = Path(PrivleapCommon.comm_dir, str(self.user_uid))

            if not os.access(socket_path, os.R_OK | os.W_OK):
                raise PermissionError(
                    f"Cannot access '{str(socket_path)}' for "
                    "reading and writing"
                )

            self.backend_socket = socket.socket(family=socket.AF_UNIX)
            self.backend_socket.connect(str(socket_path))

            self.backend_socket.settimeout(PrivleapCommon.socket_timeout)

        elif isinstance(session_info, socket.socket):
            if user_id is not None:
                user_id_struct: pwd.struct_passwd | None = (
                    PrivleapCommon.normalize_user_id(user_id)
                )
                if user_id_struct is None:
                    raise ValueError(
                        f"Account '{str(user_id)}' does not exist."
                    )
                self.user_uid = user_id_struct.pw_uid

            self.backend_socket = session_info
            self.backend_socket.settimeout(PrivleapCommon.socket_timeout)
            self.is_server_side = True

        else:
            raise ValueError("session_info is not of an expected type")

        self.is_control_session = is_control_session
        self.is_session_open = True

    def __recv_msg(self) -> bytes:
        """
        Receives a low-level message from the backend socket. You should use
        get_msg() if you want to get an actual PrivleapMsg object back.

        DO NOT USE __recv_msg() ON THE SERVER! This is intentionally vulnerable
        to a denial-of-service attack where the remote process deliberately
        sends data slowly (or just refuses to send data at all) in order to
        lock up the receiving process. This is safe for the client (which may
        need to receive very large amounts of data from the server), but
        dangerous for the server (which needs to not lock up if a client tries
        to cause large delays).
        """

        assert self.backend_socket is not None

        header_len: int = 4
        recv_buf: bytes = b""

        while len(recv_buf) != header_len:
            try:
                tmp_buf: bytes = self.backend_socket.recv(
                    header_len - len(recv_buf)
                )
            except socket.timeout:
                continue
            if tmp_buf == b"":
                raise ConnectionAbortedError("Connection unexpectedly closed")
            recv_buf += tmp_buf

        msg_len: int = int.from_bytes(recv_buf, byteorder="big")

        if self.is_server_side:
            if msg_len > 4096:
                raise ValueError("Received message is too long")

        recv_buf = b""

        while len(recv_buf) != msg_len:
            try:
                tmp_buf = self.backend_socket.recv(msg_len - len(recv_buf))
            except socket.timeout:
                continue
            if tmp_buf == b"":
                raise ConnectionAbortedError("Connection unexpectedly closed")
            recv_buf += tmp_buf

        return recv_buf

    def __recv_msg_cautious(self) -> bytes:
        """
        Receives a low-level message from the backend socket. You should use
        get_msg() if you want to get an actual PrivleapMsg object back.

        While there aren't security issues with doing so, you probably shouldn't
        use __recv_msg_cautious() on the client. It may result in a disconnect
        while the server is still trying to send data to the client. It bails
        out if a read times out, or if it takes more than five combined loop
        iterations to read a message (thus giving at most ~0.5 seconds for the
        client to send a whole message).
        """

        assert self.backend_socket is not None

        max_loops: int = 5
        header_len: int = 4
        recv_buf: bytes = b""

        while len(recv_buf) != header_len:
            if max_loops == 0:
                raise ConnectionAbortedError("Connection is too slow")
            try:
                tmp_buf: bytes = self.backend_socket.recv(
                    header_len - len(recv_buf)
                )
            except socket.timeout as e:
                raise ConnectionAbortedError("Connection locked up") from e
            if tmp_buf == b"":
                raise ConnectionAbortedError("Connection unexpectedly closed")
            recv_buf += tmp_buf
            max_loops -= 1

        msg_len: int = int.from_bytes(recv_buf, byteorder="big")

        if self.is_server_side:
            if msg_len > 4096:
                raise ValueError("Received message is too long")

        recv_buf = b""

        while len(recv_buf) != msg_len:
            if max_loops == 0:
                raise ConnectionAbortedError("Connection is too slow")
            try:
                tmp_buf = self.backend_socket.recv(msg_len - len(recv_buf))
            except socket.timeout as e:
                raise ConnectionAbortedError("Connection locked up") from e
            if tmp_buf == b"":
                raise ConnectionAbortedError("Connection unexpectedly closed")
            recv_buf += tmp_buf
            max_loops -= 1

        return recv_buf

    @staticmethod
    def __get_msg_type_field(recv_buf: bytes) -> str:
        """
        Gets the message type field from a privleap message. You should use
        get_msg() to get a message and then use isinstance() to determine
        which message type it is.
        """

        ## Default to the length of the recv_buf if no space is found
        type_field_len: int = len(recv_buf)

        ## Find first ASCII space, if it exists
        for idx, byte_val in enumerate(recv_buf):
            ## Don't allow anything other than printable 7-bit-ASCII in the type
            ## field
            if byte_val <= 0x1F or byte_val >= 0x7F:
                raise ValueError("Invalid byte found in ASCII string data")
            if byte_val == 0x20:
                type_field_len = idx
                break

        return recv_buf[:type_field_len].decode("utf-8")

    @staticmethod
    ## Splitting this up would make it less readable.
    # pylint: disable=too-many-branches
    def __parse_msg_parameters(
        recv_buf: bytes, arg_bounds: tuple[int, int], blob_at_end: bool
    ) -> Tuple[list[str], bytes | None]:
        """
        Splits apart a message's data into string and binary data parameters.
        You should use get_msg() and then use the returned object's data
        fields to get information from a privleap message.
        """

        output_list: list[str] = []
        recv_buf_pos: int = 0
        arg_count: int = 0
        processed_args: int = -1
        i: int = -1

        ## __parse_msg_parameters has to ignore the first string in the
        ## message, since the first string is the message type, not a parameter.
        ## Thus we have to parse one more string than specified by str_count.
        while True:
            if processed_args == arg_count:
                break
            i += 1

            if recv_buf_pos == len(recv_buf):
                raise ValueError("Unexpected end of recv_buf hit")

            space_idx: int = len(recv_buf)
            for j in range(recv_buf_pos, len(recv_buf)):
                ## Don't allow anything other than printable 7-bit-ASCII in the
                ## type field
                byte_val: int = recv_buf[j]
                if byte_val <= 0x1F or byte_val >= 0x7F:
                    raise ValueError("Invalid byte found in ASCII string data")
                if byte_val == 0x20:
                    space_idx = j
                    break

            ## Ignore the message type field, we parsed that out already in
            ## __get_msg_type_field
            if i == 0:
                ## If space_idx isn't equal to len(recv_buf), we hit an actual
                ## space, so we want to pick up scanning immediately *after*
                ## that space. If space_idx is equal to len(recv_buf) though,
                ## it's already at an index equal to one past the end of the
                ## data buffer, so there's no need to increment it.
                if space_idx != len(recv_buf):
                    recv_buf_pos = space_idx + 1
                else:
                    recv_buf_pos = space_idx
                continue

            ## Grab the detected string
            found_string: str = recv_buf[recv_buf_pos:space_idx].decode(
                "utf-8"
            )

            if i == 1:
                ## This is the argument count, parse it
                arg_count = PrivleapCommon.msg_arg_count_to_int(found_string)
                if arg_count < arg_bounds[0]:
                    raise ValueError(
                        f"Argument count '{arg_count}' is less than lower "
                        + f"bound '{arg_bounds[0]}'."
                    )
                if arg_count > arg_bounds[1]:
                    raise ValueError(
                        f"Argument count '{arg_count}' is greater than upper "
                        + f"bound '{arg_bounds[1]}'."
                    )
                ## Increment processed_args from -1 to 0; note that this will
                ## terminate the loop for 0-argument messages
                processed_args += 1
                if space_idx != len(recv_buf):
                    recv_buf_pos = space_idx + 1
                else:
                    recv_buf_pos = space_idx
                continue

            output_list.append(found_string)
            processed_args += 1

            if space_idx != len(recv_buf):
                ## At this point output_list contains all of the strings we
                ## want. If blob_at_end is false, we *must* be at the end of
                ## recv_buf, or someone's trying to pass buggy or malicious
                ## data. If blob_at_end is true, we want to take all remaining
                ## data in the recv_buf and return it as the blob later.
                if processed_args == arg_count and not blob_at_end:
                    raise ValueError(
                        "recv_buf contains data past the last string"
                    )
                recv_buf_pos = space_idx + 1
            else:
                ## Now the opposite is true; if blob_at_end is true, we *must*
                ## not be at the end of recv_buf, or the blob is missing.
                if processed_args == arg_count and blob_at_end:
                    raise ValueError("recv_buf is missing a binary blob!")
                recv_buf_pos = space_idx

        blob: bytes | None = None
        if blob_at_end:
            blob = recv_buf[recv_buf_pos : len(recv_buf)]

        return (output_list, blob)

    ## This is a dispatch function and should not be split up.
    # pylint: disable=too-many-return-statements, too-many-branches, too-many-statements
    def get_msg(self) -> PrivleapMsg:
        """
        Gets a message from the backend socket and returns it as a PrivleapMsg
        object. The returned object's type indicates which message was
        received, while the data fields contain the information accompanying
        the message.
        """

        if not self.is_session_open:
            raise IOError("Session is closed.")

        if self.is_server_side:
            recv_buf: bytes = self.__recv_msg_cautious()
        else:
            recv_buf = self.__recv_msg()
        msg_type_str: str = self.__get_msg_type_field(recv_buf)
        if msg_type_str not in PrivleapCommon.msg_arg_blob_data:
            raise ValueError(f"Unrecognized message type '{msg_type_str}'")

        ## Note, we parse the arguments of every single message type, even if the
        ## message should have no arguments. This is because the parser ensures
        ## that the message is well-formed, and we do not want to accept a
        ## technically usable but ill-formed message for security reasons.
        param_list: list[str]
        blob: bytes | None
        (param_list, blob) = self.__parse_msg_parameters(
            recv_buf,
            arg_bounds=PrivleapCommon.msg_arg_blob_data[msg_type_str][0:2],
            blob_at_end=PrivleapCommon.msg_arg_blob_data[msg_type_str][2],
        )

        ## Server-side control socket, we're receiving, so expect client control
        ## messages
        if self.is_control_session and self.is_server_side:
            if msg_type_str == "CREATE":
                return PrivleapControlClientCreateMsg(param_list[0])
            if msg_type_str == "DESTROY":
                return PrivleapControlClientDestroyMsg(param_list[0])
            if msg_type_str == "RELOAD":
                return PrivleapControlClientReloadMsg()
            raise ValueError(
                f"Invalid message type '{msg_type_str}' for socket"
            )

        ## Client-side control socket, we're receiving, so expect server control
        ## messages
        if self.is_control_session and not self.is_server_side:
            if msg_type_str == "OK":
                return PrivleapControlServerOkMsg()
            if msg_type_str == "CONTROL_ERROR":
                return PrivleapControlServerControlErrorMsg()
            if msg_type_str == "EXISTS":
                return PrivleapControlServerExistsMsg()
            if msg_type_str == "NOUSER":
                return PrivleapControlServerNouserMsg()
            if msg_type_str == "PERSISTENT_USER":
                return PrivleapControlServerPersistentUserMsg()
            if msg_type_str == "DISALLOWED_USER":
                return PrivleapControlServerDisallowedUserMsg()
            if msg_type_str == "EXPECTED_DISALLOWED_USER":
                return PrivleapControlServerExpectedDisallowedUserMsg()
            raise ValueError(
                f"Invalid message type '{msg_type_str}' for socket"
            )

        ## Server-side comm socket, we're receiving, so expect client comm
        ## messages
        if not self.is_control_session and self.is_server_side:
            if msg_type_str == "SIGNAL":
                return PrivleapCommClientSignalMsg(param_list[0])
            if msg_type_str == "ACCESS_CHECK":
                return PrivleapCommClientAccessCheckMsg(param_list)
            if msg_type_str == "TERMINATE":
                return PrivleapCommClientTerminateMsg()
            if msg_type_str == "STDIN":
                assert blob is not None
                return PrivleapCommClientStdinMsg(blob)
            if msg_type_str == "STDIN_END":
                return PrivleapCommClientStdinEndMsg()
            raise ValueError(
                f"Invalid message type '{msg_type_str}' for socket"
            )

        ## self.is_server_side = False, self.is_control_socket = False
        ## Client-side comm socket, we're receiving, so expect server comm
        ## messages
        if msg_type_str == "TRIGGER":
            return PrivleapCommServerTriggerMsg()
        if msg_type_str == "TRIGGER_ERROR":
            return PrivleapCommServerTriggerErrorMsg()
        if msg_type_str == "RESULT_STDOUT":
            assert blob is not None
            return PrivleapCommServerResultStdoutMsg(blob)
        if msg_type_str == "RESULT_STDERR":
            assert blob is not None
            return PrivleapCommServerResultStderrMsg(blob)
        if msg_type_str == "RESULT_EXITCODE":
            return PrivleapCommServerResultExitcodeMsg(int(param_list[0]))
        if msg_type_str == "STDIN_FULL":
            return PrivleapCommServerStdinFullMsg()
        if msg_type_str == "STDIN_FREE":
            return PrivleapCommServerStdinFreeMsg()
        if msg_type_str == "AUTHORIZED":
            return PrivleapCommServerAuthorizedMsg(param_list)
        if msg_type_str == "UNAUTHORIZED":
            return PrivleapCommServerUnauthorizedMsg(param_list)
        if msg_type_str == "ACCESS_CHECK_RESULTS_END":
            return PrivleapCommServerAccessCheckResultsEndMsg()
        raise ValueError(f"Invalid message type '{msg_type_str}' for socket")

    def __send_msg(self, msg_obj: PrivleapMsg) -> None:
        """
        Sends a message to the remote client or server. If self.is_server_side
        is True, timeouts result in the connection being considered aborted,
        otherwise timeouts are ignored.

        **This does not validate that the message being sent is appropriate
        coming from the sender.** You should use send_msg() instead.
        """

        assert self.backend_socket is not None

        msg_bytes: bytes = msg_obj.serialize()
        msg_len_bytes: bytes = len(msg_bytes).to_bytes(4, byteorder="big")
        msg_payload: bytes = msg_len_bytes + msg_bytes
        msg_payload_sent: int = 0
        while msg_payload_sent < len(msg_payload):
            try:
                msg_sent: int = self.backend_socket.send(
                    msg_payload[msg_payload_sent:]
                )
            except socket.timeout as e:
                if self.is_server_side:
                    raise ConnectionAbortedError("Connection locked up") from e
                ## not self.is_server_side
                continue
            except BrokenPipeError as e:
                raise ConnectionAbortedError(
                    "Connection unexpectedly closed"
                ) from e
            if msg_sent == 0:
                raise ConnectionAbortedError("Connection unexpectedly closed")
            msg_payload_sent += msg_sent

    def send_msg(self, msg_obj: PrivleapMsg) -> None:
        """
        Sends a message to the remote client or server. Validates that the
        message being sent is appropriate coming from the sender.
        """

        assert self.backend_socket is not None

        if not self.is_session_open:
            raise IOError("Session is closed.")

        msg_obj_type: type = type(msg_obj)

        if self.is_control_session and self.is_server_side:
            if msg_obj_type not in (
                PrivleapControlServerOkMsg,
                PrivleapControlServerControlErrorMsg,
                PrivleapControlServerExistsMsg,
                PrivleapControlServerNouserMsg,
                PrivleapControlServerPersistentUserMsg,
                PrivleapControlServerDisallowedUserMsg,
                PrivleapControlServerExpectedDisallowedUserMsg,
            ):
                raise ValueError("Invalid message type for socket.")
        elif self.is_control_session and not self.is_server_side:
            if msg_obj_type not in (
                PrivleapControlClientCreateMsg,
                PrivleapControlClientDestroyMsg,
                PrivleapControlClientReloadMsg,
            ):
                raise ValueError("Invalid message type for socket.")
        elif not self.is_control_session and self.is_server_side:
            if msg_obj_type not in (
                PrivleapCommServerTriggerMsg,
                PrivleapCommServerTriggerErrorMsg,
                PrivleapCommServerResultStdoutMsg,
                PrivleapCommServerResultStderrMsg,
                PrivleapCommServerResultExitcodeMsg,
                PrivleapCommServerStdinFullMsg,
                PrivleapCommServerStdinFreeMsg,
                PrivleapCommServerAuthorizedMsg,
                PrivleapCommServerUnauthorizedMsg,
                PrivleapCommServerAccessCheckResultsEndMsg,
            ):
                raise ValueError("Invalid message type for socket.")
        else:
            if msg_obj_type not in (
                PrivleapCommClientSignalMsg,
                PrivleapCommClientAccessCheckMsg,
                PrivleapCommClientTerminateMsg,
                PrivleapCommClientStdinMsg,
                PrivleapCommClientStdinEndMsg,
            ):
                raise ValueError("Invalid message type for socket.")

        self.__send_msg(msg_obj)

    def close_session(self) -> None:
        """
        Closes the session. No further messages can be sent by either side once
        this is called.
        """

        assert self.backend_socket is not None
        self.backend_socket.shutdown(socket.SHUT_RDWR)
        self.backend_socket.close()
        self.is_session_open = False


class PrivleapSocket:
    """
    A server-side listening socket for privleap control and comm connections.
    Use this only on the server for listening for incoming connections. Both
    the server and client should use PrivleapSession objects for actual
    communication.
    """

    def __init__(
        self, socket_type: PrivleapSocketType, user_id: str | int | None = None
    ):
        self.backend_socket: socket.socket | None = None
        self.socket_type: PrivleapSocketType | None = None
        self.user_uid: int | None = None

        if socket_type == PrivleapSocketType.CONTROL:
            if user_id is not None:
                raise ValueError(
                    "user_id is only valid with "
                    "PrivleapSocketType.COMMUNICATION"
                )
            self.backend_socket = socket.socket(family=socket.AF_UNIX)
            self.backend_socket.bind(str(PrivleapCommon.control_path))
            os.chown(PrivleapCommon.control_path, 0, 0)
            os.chmod(PrivleapCommon.control_path, stat.S_IRUSR | stat.S_IWUSR)
        else:
            if user_id is None:
                raise ValueError(
                    "user_id must be provided when using "
                    "PrivleapSocketType.COMMUNICATION"
                )

            user_id_struct: pwd.struct_passwd | None = (
                PrivleapCommon.normalize_user_id(user_id)
            )
            if user_id_struct is None:
                raise ValueError(f"Account '{str(user_id)}' does not exist.")

            target_uid = user_id_struct.pw_uid
            target_gid = user_id_struct.pw_gid

            self.backend_socket = socket.socket(family=socket.AF_UNIX)
            socket_path = Path(PrivleapCommon.comm_dir, str(target_uid))
            self.backend_socket.bind(str(socket_path))
            os.chown(socket_path, target_uid, target_gid)
            os.chmod(socket_path, stat.S_IRUSR | stat.S_IWUSR)
            self.user_uid = target_uid

        assert self.backend_socket is not None
        self.backend_socket.setblocking(False)
        self.backend_socket.listen(10)
        self.socket_type = socket_type

    def get_session(self) -> PrivleapSession:
        """
        Gets a session from the listening socket. For those used to using
        sockets directly, this is an analogue to socket.accept().
        """

        assert self.backend_socket is not None

        ## socket.accept returns a (socket, address) tuple, we only need the
        ## socket from this
        session_socket: socket.socket = self.backend_socket.accept()[0]
        if self.socket_type == PrivleapSocketType.CONTROL:
            return PrivleapSession(session_socket, is_control_session=True)

        assert self.user_uid is not None
        return PrivleapSession(
            session_socket, user_id=self.user_uid, is_control_session=False
        )

    def close(self) -> None:
        """
        Close the listening socket.
        """

        assert self.backend_socket is not None
        self.backend_socket.close()


class PrivleapTargetIdentMissingError(Exception):
    """
    Thrown during PrivleapAction construction if a target user or target group
    does not exist.
    """


# pylint: disable=too-many-instance-attributes
class PrivleapAction:
    """
    A single action defined by privleap's configuration.
    """

    ## Splitting this up would make it less readable and more bug-prone.
    # pylint: disable=too-many-arguments, too-many-branches, too-many-positional-arguments
    def __init__(
        self,
        action_name: str | None = None,
        action_command: str | None = None,
        auth_user_ids: list[str] | None = None,
        auth_group_ids: list[str] | None = None,
        target_user_id: str | int | None = None,
        target_group_id: str | int | None = None,
        stream_stdin: bool | None = None,
    ):
        self.action_name: str | None = None
        self.action_command: str | None = None
        self.auth_uids: list[int] = []
        self.auth_gids: list[int] = []
        self.target_uid: int | None = None
        self.target_gid: int | None = None
        self.auth_restricted: bool = False
        self.stream_stdin: bool = False

        if action_name is None:
            raise ValueError("action_name is empty")
        if action_command is None:
            raise ValueError("action_command is empty")

        if not PrivleapCommon.validate_id(
            action_name, PrivleapValidateType.SIGNAL_NAME
        ):
            raise ValueError(f"Action name '{action_name}' is invalid")

        if (auth_user_ids is None or len(auth_user_ids) == 0) and (
            auth_group_ids is None or len(auth_group_ids) == 0
        ):
            raise ValueError("No authorized users or groups provided!")

        if auth_user_ids is not None and len(auth_user_ids) > 0:
            self.auth_restricted = True
            for raw_auth_user_id in auth_user_ids:
                auth_user_struct: pwd.struct_passwd | None = (
                    PrivleapCommon.normalize_user_id(raw_auth_user_id)
                )
                if auth_user_struct is None:
                    ## We don't bail out on a nonexistent user since there are
                    ## legitimate situations for an action to specify an
                    ## authorized user that doesn't exist. We just skip over
                    ## nonexistent users.
                    continue
                self.auth_uids.append(auth_user_struct.pw_uid)

        if auth_group_ids is not None and len(auth_group_ids) > 0:
            self.auth_restricted = True
            for raw_auth_group_id in auth_group_ids:
                auth_group_struct: grp.struct_group | None = (
                    PrivleapCommon.normalize_group_id(raw_auth_group_id)
                )
                if auth_group_struct is None:
                    ## We don't bail out on a nonexistent group since there are
                    ## legitimate situations for an action to specify an
                    ## authorized group that doesn't exist. We just skip over
                    ## nonexistent groups.
                    continue
                self.auth_gids.append(auth_group_struct.gr_gid)

        if target_user_id is not None:
            target_user_id_struct: pwd.struct_passwd | None = (
                PrivleapCommon.normalize_user_id(target_user_id)
            )
            if target_user_id_struct is None:
                logging.warning(
                    "PrivleapAction: Account '%s' specified by field "
                    "'TargetUser' of action '%s' does not exist.",
                    str(target_user_id),
                    action_name,
                )
                raise PrivleapTargetIdentMissingError()
            target_user_id = target_user_id_struct.pw_uid
            assert isinstance(target_user_id, int)

        if target_group_id is not None:
            target_group_id_struct: grp.struct_group | None = (
                PrivleapCommon.normalize_group_id(target_group_id)
            )
            if target_group_id_struct is None:
                logging.warning(
                    "PrivleapAction: Group '%s' specified by field "
                    "'TargetGroup' of action '%s' does not exist.",
                    str(target_group_id),
                    action_name,
                )
                raise PrivleapTargetIdentMissingError()
            target_group_id = target_group_id_struct.gr_gid
            assert isinstance(target_group_id, int)

        self.action_name = action_name
        self.action_command = action_command
        self.target_uid = target_user_id
        self.target_gid = target_group_id
        if stream_stdin:
            self.stream_stdin = True


ConfigData: TypeAlias = Tuple[
    list[PrivleapAction],
    list[int],
    list[int],
    list[int],
    list[int],
]


class PrivleapCommon:
    """
    Common constants and functions used throughout privleap.
    """

    state_dir: Path = Path("/run/privleapd")
    control_path: Path = Path(state_dir, "control")
    comm_dir: Path = Path(state_dir, "comm")
    ## Only an extremely poorly designed client or server will ever fail to
    ## work quickly enough for a 0.1-second timeout to be too short. On the
    ## other hand, a malicious client may attempt to lock up privleapd by
    ## sending incomplete data and then hanging forever, so we timeout very
    ## quickly to avoid this attack.
    socket_timeout: float = 0.1
    config_file_regex: re.Pattern[str] = re.compile(r"[-A-Za-z0-9_]+\.conf\Z")
    user_name_regex: re.Pattern[str] = re.compile(
        r"[a-zA-Z_][-a-zA-Z0-9_]*\$?\Z"
    )
    uid_regex: re.Pattern[str] = re.compile(r"[0-9]+\Z")
    signal_name_regex: re.Pattern[str] = re.compile(r"[-A-Za-z0-9_.]+\Z")
    ## For each tuple, field 1 is the argument count lower bound, field 2 is
    ## the argument count upper bound, and field 3 is whether a binary blob is
    ## expected or not.
    msg_arg_blob_data: dict[str, tuple[int, int, bool]] = {
        "CREATE": (1, 1, False),
        "DESTROY": (1, 1, False),
        "RELOAD": (0, 0, False),
        "OK": (0, 0, False),
        "CONTROL_ERROR": (0, 0, False),
        "EXISTS": (0, 0, False),
        "NOUSER": (0, 0, False),
        "PERSISTENT_USER": (0, 0, False),
        "DISALLOWED_USER": (0, 0, False),
        "EXPECTED_DISALLOWED_USER": (0, 0, False),
        "SIGNAL": (1, 1, False),
        "ACCESS_CHECK": (1, 63, False),
        "TERMINATE": (0, 0, False),
        "STDIN": (0, 0, True),
        "STDIN_END": (0, 0, False),
        "TRIGGER": (0, 0, False),
        "TRIGGER_ERROR": (0, 0, False),
        "RESULT_STDOUT": (0, 0, True),
        "RESULT_STDERR": (0, 0, True),
        "RESULT_EXITCODE": (1, 1, False),
        "STDIN_FULL": (0, 0, False),
        "STDIN_FREE": (0, 0, False),
        "AUTHORIZED": (1, 63, False),
        "UNAUTHORIZED": (1, 63, False),
        "ACCESS_CHECK_RESULTS_END": (0, 0, False),
    }

    @staticmethod
    def validate_id(
        id_string: str, validate_type: PrivleapValidateType
    ) -> bool:
        """
        Validates id_string against a predefined regex. The regex used for
        validation is specified by validate_type.
        """

        if len(id_string) > 100:
            return False

        if validate_type is PrivleapValidateType.USER_GROUP_NAME:
            if PrivleapCommon.user_name_regex.match(id_string):
                return True
        elif validate_type is PrivleapValidateType.USER_GROUP_UID:
            if PrivleapCommon.uid_regex.match(id_string):
                return True
        elif validate_type is PrivleapValidateType.CONFIG_FILE:
            if PrivleapCommon.config_file_regex.match(id_string):
                return True
        elif validate_type is PrivleapValidateType.SIGNAL_NAME:
            if PrivleapCommon.signal_name_regex.match(id_string):
                return True

        return False

    @staticmethod
    def check_secure_file_permissions(file_id: str | int) -> bool:
        """
        Returns True if the file pointed to by the path or file descriptor in
        file_id is owned by UID 0 / GID 0 and is not world-writable.
        """

        try:
            stat_result: os.stat_result = os.stat(file_id)
        except Exception:
            return False
        if stat_result.st_uid != 0:
            return False
        if stat_result.st_gid != 0:
            return False
        if stat_result.st_mode & stat.S_IWOTH:
            return False
        return True

    @staticmethod
    ## TODO: Split this up somehow.
    # pylint: disable=too-many-locals, too-many-branches, too-many-statements, too-many-return-statements
    def parse_config_file(config_file: Path) -> ConfigData | str:
        """
        Parses the data from a privleap configuration file and returns all
        privleap actions defined therein.
        """

        action_output_list: list[PrivleapAction] = []
        persistent_uid_output_list: list[int] = []
        allowed_uid_output_list: list[int] = []
        allowed_gid_output_list: list[int] = []
        expected_disallowed_uid_output_list: list[int] = []
        current_section_type: PrivleapConfigSection = (
            PrivleapConfigSection.NONE
        )
        line_idx: int = 0
        detect_comment_regex: re.Pattern[str] = re.compile(r"\s*#")
        detect_header_regex: re.Pattern[str] = re.compile(r"\[.*]\Z")
        current_header_name: str | None = None
        current_action_name: str | None = None
        current_action_command: str | None = None
        current_auth_user_ids: list[str] = []
        current_auth_group_ids: list[str] = []
        current_target_user_id: str | None = None
        current_target_group_id: str | None = None
        current_stream_stdin: bool | None = None
        first_header_parsed: bool = False
        with open(config_file, "r", encoding="utf-8") as conf_stream:
            if not PrivleapCommon.check_secure_file_permissions(
                ## We check the file descriptor, NOT THE FILE PATH, to avoid
                ## a TOCTOU vulnerability in the event we're handling a
                ## symlink.
                conf_stream.fileno()
            ):
                return (
                    f"Config file '{config_file}' has insecure permissions; "
                    "it must be owned by 'root:root' and not be "
                    "world-writable!"
                )
            for line in conf_stream:
                line_idx += 1
                line = line.strip()
                if line == "":
                    continue

                if detect_comment_regex.match(line):
                    continue

                if detect_header_regex.match(line):
                    if first_header_parsed:
                        if (
                            current_section_type
                            == PrivleapConfigSection.ACTION
                        ):
                            assert current_header_name is not None
                            assert current_action_name is not None
                            if current_action_command is None:
                                return PrivleapCommon.find_bad_config_header(
                                    config_file,
                                    current_action_name,
                                    "No command configured for action:",
                                )
                            if not PrivleapCommon.validate_id(
                                current_action_name,
                                PrivleapValidateType.SIGNAL_NAME,
                            ):
                                return PrivleapCommon.find_bad_config_header(
                                    config_file,
                                    current_action_name,
                                    "Invalid action name:",
                                )
                            if (
                                len(current_auth_user_ids) == 0
                                and len(current_auth_group_ids) == 0
                            ):
                                return PrivleapCommon.find_bad_config_header(
                                    config_file,
                                    current_action_name,
                                    "No authorized users or groups for "
                                    "action:",
                                )
                            try:
                                action_output_list.append(
                                    PrivleapAction(
                                        current_action_name,
                                        current_action_command,
                                        current_auth_user_ids,
                                        current_auth_group_ids,
                                        current_target_user_id,
                                        current_target_group_id,
                                        current_stream_stdin,
                                    )
                                )
                            except PrivleapTargetIdentMissingError:
                                ## Target user/group does not exist on this
                                ## system, skip registering action.
                                pass
                            ## We don't need to nullify current_action_name since
                            ## we set its value below.
                            # current_action_name = None
                            current_action_command = None
                            current_auth_user_ids = []
                            current_auth_group_ids = []
                            current_target_user_id = None
                            current_target_group_id = None
                            current_stream_stdin = None
                    else:
                        first_header_parsed = True

                    current_header_name = line[1 : len(line) - 1]
                    if current_header_name == "persistent-users":
                        current_section_type = (
                            PrivleapConfigSection.PERSISTENT_USERS
                        )
                    elif current_header_name == "allowed-users":
                        current_section_type = (
                            PrivleapConfigSection.ALLOWED_USERS
                        )
                    elif current_header_name == "expected-disallowed-users":
                        current_section_type = (
                            PrivleapConfigSection.EXPECTED_DISALLOWED_USERS
                        )
                    elif current_header_name[:7] == "action:":
                        current_action_name = current_header_name[7:]
                        current_section_type = PrivleapConfigSection.ACTION
                    else:
                        return (
                            f"{config_file}:{line_idx}:error:"
                            f"Unrecognized header '{current_header_name}'"
                        )
                    continue

                ## Config lines are only valid if under a header, if we hit a
                ## config line before a header something is wrong
                if not first_header_parsed:
                    return (
                        f"{config_file}:{line_idx}:error:Config line "
                        f"before header"
                    )

                line_parts: list[str] = line.split("=", maxsplit=1)
                if len(line_parts) != 2:
                    return f"{config_file}:{line_idx}:error:Invalid syntax"

                config_key: str = line_parts[0]
                config_val: str = line_parts[1]
                user_id_struct: pwd.struct_passwd | None
                group_id_struct: grp.struct_group | None
                if config_val.strip() == "":
                    return f"{config_file}:{line_idx}:error:Empty config value"
                if (
                    current_section_type
                    == PrivleapConfigSection.PERSISTENT_USERS
                ):
                    if config_key == "User":
                        assert config_val is not None
                        user_id_struct = PrivleapCommon.normalize_user_id(
                            config_val
                        )
                        if user_id_struct is not None:
                            if (
                                user_id_struct.pw_uid
                                not in persistent_uid_output_list
                            ):
                                persistent_uid_output_list.append(
                                    user_id_struct.pw_uid
                                )
                        else:
                            return (
                                f"{config_file}:{line_idx}:error:"
                                "Requested persistent user account "
                                f"'{config_val}' does not exist"
                            )
                    else:
                        return (
                            f"{config_file}:{line_idx}:error:Unrecognized "
                            f"key '{config_key}' found under header "
                            f"'{current_header_name}'"
                        )
                elif (
                    current_section_type == PrivleapConfigSection.ALLOWED_USERS
                ):
                    if config_key == "User":
                        assert config_val is not None
                        user_id_struct = PrivleapCommon.normalize_user_id(
                            config_val
                        )
                        if user_id_struct is not None:
                            if (
                                user_id_struct.pw_uid
                                not in allowed_uid_output_list
                            ):
                                allowed_uid_output_list.append(
                                    user_id_struct.pw_uid
                                )
                    elif config_key == "Group":
                        assert config_val is not None
                        group_id_struct = PrivleapCommon.normalize_group_id(
                            config_val
                        )
                        if group_id_struct is not None:
                            if (
                                group_id_struct.gr_gid
                                not in allowed_gid_output_list
                            ):
                                allowed_gid_output_list.append(
                                    group_id_struct.gr_gid
                                )
                    else:
                        return (
                            f"{config_file}:{line_idx}:error:Unrecognized "
                            f"key '{config_key}' found under header "
                            f"'{current_header_name}'"
                        )
                elif (
                    current_section_type
                    == PrivleapConfigSection.EXPECTED_DISALLOWED_USERS
                ):
                    if config_key == "User":
                        assert config_val is not None
                        user_id_struct = PrivleapCommon.normalize_user_id(
                            config_val
                        )
                        if user_id_struct is not None:
                            if (
                                user_id_struct.pw_uid
                                not in expected_disallowed_uid_output_list
                            ):
                                expected_disallowed_uid_output_list.append(
                                    user_id_struct.pw_uid
                                )
                    else:
                        return (
                            f"{config_file}:{line_idx}:error:Unrecognized "
                            f"key '{config_key}' found under header "
                            f"'{current_header_name}'"
                        )
                else:
                    if config_key == "Command":
                        if current_action_command is None:
                            current_action_command = config_val
                        else:
                            return (
                                f"{config_file}:{line_idx}:error:Multiple "
                                "'Command' keys in action "
                                f"'{current_action_name}'"
                            )
                    elif config_key == "AuthorizedUsers":
                        assert config_val is not None
                        if len(current_auth_user_ids) == 0:
                            current_auth_user_ids = config_val.split(",")
                        else:
                            return (
                                f"{config_file}:{line_idx}:error:"
                                f"Multiple 'AuthorizedUsers' keys in action "
                                f"'{current_action_name}'"
                            )
                    elif config_key == "AuthorizedGroups":
                        assert config_val is not None
                        if len(current_auth_group_ids) == 0:
                            current_auth_group_ids = config_val.split(",")
                        else:
                            return (
                                f"{config_file}:{line_idx}:error:"
                                f"Multiple 'AuthorizedGroups' keys in action "
                                f"'{current_action_name}'"
                            )
                    elif config_key == "TargetUser":
                        if current_target_user_id is None:
                            current_target_user_id = config_val
                        else:
                            return (
                                f"{config_file}:{line_idx}:error:"
                                f"Multiple 'TargetUser' keys in action "
                                f"'{current_action_name}'"
                            )
                    elif config_key == "TargetGroup":
                        if current_target_group_id is None:
                            current_target_group_id = config_val
                        else:
                            return (
                                f"{config_file}:{line_idx}:error:"
                                f"Multiple 'TargetGroup' keys in action "
                                f"'{current_action_name}'"
                            )
                    elif config_key == "StreamStdin":
                        config_val = config_val.lower()
                        if current_stream_stdin is not None:
                            return (
                                f"{config_file}:{line_idx}:error:"
                                f"Multiple 'StreamStdin' keys in action "
                                f"'{current_action_name}'"
                            )
                        if config_val == "true":
                            current_stream_stdin = True
                        elif config_val == "false":
                            current_stream_stdin = False
                        else:
                            return (
                                f"{config_file}:{line_idx}:error:"
                                f"'StreamStdin' value '{config_val}' in "
                                f"action '{current_action_name}' is neither "
                                "'true' nor 'false'"
                            )
                    else:
                        return (
                            f"{config_file}:{line_idx}:error:Unrecognized "
                            f"key '{config_key}' found under header "
                            f"'{current_header_name}'"
                        )

        ## The last action in the file may not be in the list yet, add it now
        ## if needed
        if current_section_type == PrivleapConfigSection.ACTION:
            assert current_action_name is not None
            if current_action_command is None:
                return PrivleapCommon.find_bad_config_header(
                    config_file,
                    current_action_name,
                    "No command configured for action:",
                )
            if not PrivleapCommon.validate_id(
                current_action_name, PrivleapValidateType.SIGNAL_NAME
            ):
                return PrivleapCommon.find_bad_config_header(
                    config_file, current_action_name, "Invalid action name:"
                )
            if (
                len(current_auth_user_ids) == 0
                and len(current_auth_group_ids) == 0
            ):
                return PrivleapCommon.find_bad_config_header(
                    config_file,
                    current_action_name,
                    "No authorized users or groups for action:",
                )
            try:
                action_output_list.append(
                    PrivleapAction(
                        current_action_name,
                        current_action_command,
                        current_auth_user_ids,
                        current_auth_group_ids,
                        current_target_user_id,
                        current_target_group_id,
                        current_stream_stdin,
                    )
                )
            except PrivleapTargetIdentMissingError:
                ## Target user/group does not exist on this system, skip
                ## registering action.
                pass

        return (
            action_output_list,
            persistent_uid_output_list,
            allowed_uid_output_list,
            allowed_gid_output_list,
            expected_disallowed_uid_output_list,
        )

    @staticmethod
    def find_bad_config_header(
        config_file: Path, target_header: str, msg: str
    ) -> str:
        """
        Finds the line number a specific header in the specified config file is
        at, and returns the error line for it.
        """

        line_idx: int = 0
        line_idx_str: str = "UNKNOWN_LINE"
        with open(config_file, "r", encoding="utf-8") as conf_stream:
            for line in conf_stream:
                line_idx += 1
                line = line.strip()
                if line == f"[action:{target_header}]":
                    line_idx_str = str(line_idx)
                    break
        return f"{config_file}:{line_idx_str}:error:{msg} '{target_header}'"

    @staticmethod
    def normalize_user_id(user_id: str | int) -> pwd.struct_passwd | None:
        """
        Ensures the user with the specified name or UID exists on the system.
        Returns None if the user doesn't exist, or the user details if the user
        does exist.
        """

        user_info: pwd.struct_passwd | None = None

        if isinstance(user_id, str):
            if PrivleapCommon.validate_id(
                user_id, PrivleapValidateType.USER_GROUP_NAME
            ):
                try:
                    user_info = pwd.getpwnam(user_id)
                except Exception:
                    return None
            elif PrivleapCommon.validate_id(
                user_id, PrivleapValidateType.USER_GROUP_UID
            ):
                try:
                    user_info = pwd.getpwuid(int(user_id))
                except Exception:
                    return None
        else:  ## isinstance(user_id, int)
            try:
                user_info = pwd.getpwuid(user_id)
            except Exception:
                return None

        return user_info

    @staticmethod
    def normalize_group_id(group_id: str | int) -> grp.struct_group | None:
        """
        Ensures the group with the specified name or GID exists on the system.
        Returns None if the group doesn't exist, or the group details if the
        group does exist.
        """

        group_info: grp.struct_group | None = None

        if isinstance(group_id, str):
            if PrivleapCommon.validate_id(
                group_id, PrivleapValidateType.USER_GROUP_NAME
            ):
                try:
                    group_info = grp.getgrnam(group_id)
                except Exception:
                    return None
            elif PrivleapCommon.validate_id(
                group_id, PrivleapValidateType.USER_GROUP_UID
            ):
                try:
                    group_info = grp.getgrgid(int(group_id))
                except Exception:
                    return None
        else:  ## isinstance(group_id, int)
            try:
                group_info = grp.getgrgid(group_id)
            except Exception:
                return None

        return group_info

    @staticmethod
    def int_to_msg_arg_count(arg_count: int) -> str:
        """
        Converts a number between 0 and 63 inclusive to a Base64-like digit
        representing the argument count for a message.
        """

        if arg_count < 0:
            raise ValueError("arg_count must be greater than 0.")
        if arg_count > 63:
            raise ValueError("arg_count must not be greater than 63.")
        if 0 <= arg_count <= 9:
            return chr(ord("0") + arg_count)
        if 10 <= arg_count <= 35:
            return chr(ord("A") + (arg_count - 10))
        if 36 <= arg_count <= 61:
            return chr(ord("a") + (arg_count - 36))
        if arg_count == 62:
            return "+"
        ## arg_count == 63
        return "/"

    @staticmethod
    def msg_arg_count_to_int(arg_count: str) -> int:
        """
        Converts a Base64-like digit representing the argument count for a
        message to a number.
        """

        if len(arg_count) != 1:
            raise ValueError("arg_count must be a single-character string.")
        if "0" <= arg_count <= "9":
            return ord(arg_count) - ord("0")
        if "A" <= arg_count <= "Z":
            return (ord(arg_count) - ord("A")) + 10
        if "a" <= arg_count <= "z":
            return (ord(arg_count) - ord("a")) + 36
        if arg_count == "+":
            return 62
        if arg_count == "/":
            return 63
        raise ValueError(
            "arg_count does not appear to be a valid argument count digit."
        )
