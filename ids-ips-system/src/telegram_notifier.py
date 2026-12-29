import requests
import threading
from datetime import datetime

from config import TELEGRAM_BOT_TOKEN as BOT_TOKEN, TELEGRAM_CHAT_ID as CHAT_ID


def _send_message_sync():
    if not BOT_TOKEN or not CHAT_ID:
        print("[!] Chưa cấu hình Bot Token hoặc Chat ID.")
        return

    url = (
        f"https://api.telegram.org/bot"
        f"{BOT_TOKEN}/sendMessage"
    )

    current_time = datetime.now().astimezone().strftime(
        "%d/%m/%Y %H:%M:%S %Z"
    )

    message = (
        "<b>[IDS/IPS ALERT] - PHÁT HIỆN BẤT THƯỜNG!</b>\n"
        "Hệ thống máy chủ tệp tin có thể đang bị tấn công!\n"
        f"<b>Thời gian ghi nhận:</b> {current_time}\n"
        "<b>IDS/IPS System đã tự động kích hoạt cơ chế phòng thủ. Vui lòng truy cập hệ thống để kiểm tra và xác nhận!</b>"
    )

    payload = {
        "chat_id": CHAT_ID,
        "text": message,
        "parse_mode": "HTML"
    }

    try:
        response = requests.post(
            url,
            json=payload,
            timeout=10
        )

        response.raise_for_status()
        result = response.json()

        if result.get("ok"):
            print("[+] Gửi thông báo thành công.")
        else:
            print("[!] Telegram:", result.get("description"))

    except requests.RequestException as exc:
        print(f"[!] Lỗi gửi Telegram: {str(exc).replace(BOT_TOKEN, '***')}")


def trigger_telegram_alert():
    threading.Thread(
        target=_send_message_sync,
        daemon=True
    ).start()

