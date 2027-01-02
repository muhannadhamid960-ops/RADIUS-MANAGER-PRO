import socket

from app.routeros_api import (
    RouterOSAPIError, decode_length, encode_length, encode_word,
    parse_sentence, read_sentence,
)


def test_routeros_length_encoding_round_trips_boundaries():
    for value in (0, 1, 127, 128, 255, 16383, 16384, 0x1FFFFF,
                  0x200000, 0x0FFFFFFF, 0x10000000, 0xFFFFFFFF):
        left, right = socket.socketpair()
        try:
            left.sendall(encode_length(value))
            assert decode_length(right) == value
        finally:
            left.close()
            right.close()


def test_routeros_sentence_parses_reply_attributes():
    left, right = socket.socketpair()
    try:
        left.sendall(encode_word("!re") + encode_word("=name=ether1") +
                     encode_word("=running=true") + b"\\x00")
        kind, attributes = parse_sentence(read_sentence(right))
        assert kind == "!re"
        assert attributes == {"name": "ether1", "running": "true"}
    finally:
        left.close()
        right.close()


def test_routeros_rejects_invalid_length_prefix():
    left, right = socket.socketpair()
    try:
        left.sendall(b"\\xf1")
        try:
            decode_length(right)
        except RouterOSAPIError:
            pass
        else:
            raise AssertionError("invalid RouterOS length prefix was accepted")
    finally:
        left.close()
        right.close()
