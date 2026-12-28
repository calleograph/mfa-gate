"""Устройство в запросе входа: браузер и ОС из User-Agent, Calling-Station-Id из RADIUS, чужая строка не попадает как есть."""
from datetime import UTC, datetime

from mfa_gate.api.device import _item
from mfa_gate.models import AuthRequest
from mfa_gate.services import messenger
from mfa_gate.services.policy import browser_and_system, device_text

CHROME_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
SAFARI_IOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
EDGE_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 Edg/124.0"
ANDROID_CHROME = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36"


def test_user_agent_becomes_browser_and_system():
    assert browser_and_system(CHROME_WIN) == "Chrome · Windows"
    assert browser_and_system(SAFARI_IOS) == "Safari · iOS"
    assert browser_and_system(EDGE_MAC) == "Edge · macOS"
    assert browser_and_system(ANDROID_CHROME) == "Chrome · Android"
    assert browser_and_system("") is None and browser_and_system(None) is None


def test_foreign_device_text_is_cleaned_and_cut():
    assert device_text("aa:bb:cc:dd:ee:ff\x1b[2J\r\nIPHONE") == "aa:bb:cc:dd:ee:ff[2JIPHONE"
    assert len(device_text("x" * 5000)) == 255
    assert device_text("\x00\x07  ") is None
    unknown = browser_and_system("Robot\x07\x1b[31m " + "y" * 400)
    assert "\x1b" not in unknown and "\x07" not in unknown and len(unknown) <= 255


def test_request_text_shows_device_once_for_radius():
    web = AuthRequest(login="i.petrov", resource_name="VPN", source_ip="192.0.2.5", device="Chrome · Windows")
    text = messenger.request_text(web)
    assert "Адрес: 192.0.2.5" in text and "Устройство: Chrome · Windows" in text
    radius = AuthRequest(login="i.petrov", resource_name="VPN", source_ip="aa:bb:cc:dd:ee:ff", device="aa:bb:cc:dd:ee:ff")
    radius_text = messenger.request_text(radius)
    assert radius_text.count("aa:bb:cc:dd:ee:ff") == 1 and "Устройство: aa:bb:cc:dd:ee:ff" in radius_text


def test_app_item_hides_login_when_organization_asks_and_carries_device():
    now = datetime.now(UTC)
    req = AuthRequest(login="i.petrov", resource_name="VPN", source_ip="192.0.2.5", device="Chrome · Windows", status="pending",
                      created_at=now, expires_at=now)
    shown = _item(req, False, False)
    assert shown["login"] == "i.petrov" and shown["device"] == "Chrome · Windows"
    hidden = _item(req, False, True)
    assert hidden["login"] == "" and hidden["device"] == "Chrome · Windows" and "i.petrov" not in str(hidden)
