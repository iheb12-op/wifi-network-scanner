"""Unit tests for scanner.parser."""

import pytest

from scanner.parser import (
    AccessPoint,
    parse_nmcli_output,
    parse_netsh_output,
    _classify_security,
    _channel_from_frequency,
)


def test_access_point_is_open_true_for_empty_security():
    ap = AccessPoint(
        ssid="Test", bssid="AA:BB:CC:DD:EE:FF", channel=6,
        frequency_mhz=2437, signal_dbm=-50, security="", encryption="None",
    )
    assert ap.is_open is True


def test_access_point_is_open_false_for_wpa2():
    ap = AccessPoint(
        ssid="Test", bssid="AA:BB:CC:DD:EE:FF", channel=6,
        frequency_mhz=2437, signal_dbm=-50, security="WPA2", encryption="AES/CCMP",
    )
    assert ap.is_open is False


def test_access_point_signal_quality_bounds():
    strong = AccessPoint("A", "AA:BB:CC:DD:EE:FF", 1, 2412, -30, "WPA2", "AES")
    weak = AccessPoint("B", "AA:BB:CC:DD:EE:FF", 1, 2412, -110, "WPA2", "AES")
    assert strong.signal_quality_percent == 100
    assert weak.signal_quality_percent == 0


def test_access_point_hidden_ssid_dict_label():
    ap = AccessPoint("", "AA:BB:CC:DD:EE:FF", 1, 2412, -50, "WPA2", "AES", hidden=True)
    assert ap.to_dict()["ssid"] == "<Hidden Network>"


@pytest.mark.parametrize(
    "raw,expected_security",
    [
        ("", "Open"),
        ("--", "Open"),
        ("WPA2", "WPA2"),
        ("WPA3", "WPA3"),
        ("WPA1 WPA2", "WPA2"),
        ("WEP", "WEP"),
        ("SOMETHING-WEIRD", "Unknown"),
    ],
)
def test_classify_security(raw, expected_security):
    security, _ = _classify_security(raw)
    assert security == expected_security


def test_parse_nmcli_output_basic():
    raw = "MyHomeWiFi:AA\\:BB\\:CC\\:DD\\:EE\\:FF:6:2437 MHz:80:WPA2\n"
    result = parse_nmcli_output(raw)
    assert len(result) == 1
    ap = result[0]
    assert ap.ssid == "MyHomeWiFi"
    assert ap.bssid == "AA:BB:CC:DD:EE:FF"
    assert ap.channel == 6
    assert ap.security == "WPA2"


def test_parse_nmcli_output_hidden_network():
    raw = ":AA\\:BB\\:CC\\:DD\\:EE\\:FF:1:2412 MHz:50:WPA2\n"
    result = parse_nmcli_output(raw)
    assert len(result) == 1
    assert result[0].hidden is True
    assert result[0].ssid == ""


def test_parse_nmcli_output_empty_string():
    assert parse_nmcli_output("") == []


@pytest.mark.parametrize(
    "freq,expected_channel",
    [
        (2412, 1),
        (2437, 6),
        (2462, 11),
        (2484, 14),
        (5180, 36),
    ],
)
def test_channel_from_frequency(freq, expected_channel):
    assert _channel_from_frequency(freq) == expected_channel


def test_parse_netsh_output_english():
    raw = """
SSID 1 : HomeNetwork_5G
    Authentication      : WPA2-Personal
    Encryption          : AES
    BSSID 1                  : aa:bb:cc:dd:ee:ff
         Signal             : 88%
         Channel            : 40
"""
    result = parse_netsh_output(raw)
    assert len(result) == 1
    assert result[0].ssid == "HomeNetwork_5G"
    assert result[0].bssid == "AA:BB:CC:DD:EE:FF" or result[0].bssid == "aa:bb:cc:dd:ee:ff"
    assert result[0].channel == 40
    assert result[0].security == "WPA2"


def test_parse_netsh_output_french_locale():
    """Regression test: French Windows uses 'Authentification'/'Canal'/'Ouvert'."""
    raw = """
SSID 1 : HomeNetwork_5G
    Authentification      : WPA2-Personnel
    Chiffrement           : AES
    BSSID 1                  : aa:bb:cc:dd:ee:ff
         Signal             : 88%
         Canal              : 40

SSID 2 : Office_Guest
    Authentification      : Ouvert
    Chiffrement           : Aucune
    BSSID 1                  : 11:22:33:44:55:66
         Signal             : 60%
         Canal              : 6
"""
    result = parse_netsh_output(raw)
    assert len(result) == 2

    home = next(ap for ap in result if ap.ssid == "HomeNetwork_5G")
    assert home.channel == 40
    assert home.security == "WPA2"
    assert home.is_open is False

    guest = next(ap for ap in result if ap.ssid == "Office_Guest")
    assert guest.channel == 6
    assert guest.security == "Open"
    assert guest.is_open is True


def test_parse_netsh_output_does_not_confuse_bssid_with_ssid():
    """Regression test: 'BSSID N :' must not be mistaken for 'SSID N :'."""
    raw = """
SSID 1 : Net_A
    Authentication : Open
    Encryption     : None
    BSSID 1        : 11:11:11:11:11:11
         Signal    : 50%
         Channel   : 1

SSID 2 : Net_B
    Authentication : WPA2-Personal
    Encryption     : AES
    BSSID 1        : 22:22:22:22:22:22
         Signal    : 70%
         Channel   : 6
"""
    result = parse_netsh_output(raw)
    ssids = {ap.ssid for ap in result}
    assert ssids == {"Net_A", "Net_B"}


def test_parse_netsh_output_handles_nbsp_mojibake():
    """
    Regression test: real French Windows output, when decoded with the
    wrong codepage upstream, can turn non-breaking spaces into 'Â\\xa0'
    mojibake around colons (e.g. "SSID 1Â\\xa0: Name"). The parser must
    still extract results correctly.
    """
    raw = (
        "SSID 1\u00c2\u00a0: TOPNETB10B4676\n"
        "    Type de r\u00e9seau\u00c2\u00a0         : Infrastructure\n"
        "    Authentification\u00c2\u00a0       : WPA2\u00c2\u00a0-\u00c2\u00a0Personnel\n"
        "    Chiffrement\u00c2\u00a0            : CCMP\n"
        "    BSSID 1                 : e4:fb:5d:04:33:c8\n"
        "         Signal             : 100%\n"
        "         Canal            : 10\n"
    )
    result = parse_netsh_output(raw)
    assert len(result) == 1
    assert result[0].ssid == "TOPNETB10B4676"
    assert result[0].channel == 10
    assert result[0].security == "WPA2"
