import pytest
from app.auth.session import hash_token, generate_token


def test_generate_token_is_64_chars():
    token = generate_token()
    assert len(token) == 64


def test_hash_token_is_deterministic():
    token = generate_token()
    assert hash_token(token) == hash_token(token)


def test_hash_token_differs_from_token():
    token = generate_token()
    assert hash_token(token) != token


def test_different_tokens_produce_different_hashes():
    t1, t2 = generate_token(), generate_token()
    assert hash_token(t1) != hash_token(t2)
