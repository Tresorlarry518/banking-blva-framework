"""Unit tests for the safety guard that keeps testing to local targets."""
import pytest

from bltf.config import Config, UnsafeTargetError, _host_is_local_or_private


def test_local_and_private_hosts_allowed():
    assert _host_is_local_or_private("localhost")
    assert _host_is_local_or_private("127.0.0.1")
    assert _host_is_local_or_private("10.0.0.1")
    assert _host_is_local_or_private("192.168.1.10")
    assert _host_is_local_or_private("172.16.5.4")


def test_public_ip_rejected():
    # A public IP needs no DNS and must be refused.
    assert not _host_is_local_or_private("8.8.8.8")


def test_validate_passes_for_local_target():
    cfg = Config(base_url="http://127.0.0.1:5000").validate()
    assert cfg.host == "127.0.0.1"


def test_validate_rejects_external_target():
    with pytest.raises(UnsafeTargetError):
        Config(base_url="http://8.8.8.8/").validate()


def test_validate_allows_external_with_opt_in():
    cfg = Config(base_url="http://8.8.8.8/", allow_external=True).validate()
    assert cfg.host == "8.8.8.8"


def test_validate_rejects_bad_scheme():
    with pytest.raises(UnsafeTargetError):
        Config(base_url="ftp://127.0.0.1/").validate()
