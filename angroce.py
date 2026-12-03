"""
ANGROCE — Letters beyond time.
Một lá thư như 1 cái thơm má. Hãy thơm những người mà bạn quý mến mỗi ngày nhé.

Single-file Discord time-capsule bot using discord.py + SQLite.
Python 3.10+ recommended.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from zoneinfo import ZoneInfo

import discord
from discord import app_commands
from discord.ext import tasks

# ==============================================================================
# CẤU HÌNH MẶC ĐỊNH & THƯƠNG HIỆU ANGROCE
# ==============================================================================

BRAND_NAME = "ANGROCE"
TAGLINE = "Letters beyond time."
DEFAULT_TZ_NAME = "Asia/Ho_Chi_Minh"
DEFAULT_TZ = ZoneInfo(DEFAULT_TZ_NAME)
TIME_FORMAT = "%Y-%m-%d %H:%M"

# Màu chủ đạo: Dusty lavender / dusty pink (#D6B8CA)
EMBED_COLOR = 0xD6B8CA
SEALED_COLOR = 0xC9A9BE
UNLOCKED_COLOR = 0xE5D4DE
WARN_COLOR = 0xD99B9B

DB_PATH = Path(os.getenv("ANGROCE_DB_PATH", "angroce.sqlite3"))
DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
ENCRYPTION_KEY_RAW = os.getenv("ANGROCE_ENCRYPTION_KEY", "").strip()

# Trạng thái thư chuẩn hóa
STATUS_SEALED = "Sealed / Pending"
STATUS_READY = "Ready to open"
STATUS_DELIVERED = "Delivered"
STATUS_UNLOCKED = "Unlocked"

CUSTOM_ID_PREFIX = "angroce:open:"


# ==============================================================================
# LỚP MÃ HÓA TÙY CHỌN CHO NỘI DUNG TRONG SQLITE
# ==============================================================================
# Nếu đặt biến môi trường ANGROCE_ENCRYPTION_KEY, tiêu đề & nội dung thư sẽ được
# mã hóa stream XOR + HMAC-SHA256 (chỉ dùng thư viện chuẩn Python, không cần
# cài thêm gói ngoài). Nếu không đặt khóa, hệ thống vẫn hoạt động bình thường
# và đánh dấu cờ is_encrypted = 0.


class LetterCipher:
    """Mã hóa/giải mã xác thực (Encrypt-then-MAC) dựa trên ANGROCE_ENCRYPTION_KEY."""

    def __init__(self, secret: str) -> None:
        self.enabled = bool(secret)
        if self.enabled:
            digest = hashlib.sha256(secret.encode("utf-8")).digest()
            self._enc_key = hashlib.sha256(b"angroce-enc:" + digest).digest()
            self._mac_key = hashlib.sha256(b"angroce-mac:" + digest).digest()
        else:
            self._enc_key = b""
            self._mac_key = b""

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hashlib.sha256(
                self._enc_key + nonce + counter.to_bytes(8, "big")
            ).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])

    def encrypt(self, plaintext: str) -> tuple[str, int]:
        if not self.enabled:
            return plaintext, 0
        nonce = os.urandom(16)
        data = plaintext.encode("utf-8")
        ks = self._keystream(nonce, len(data))
        cipher = bytes(a ^ b for a, b in zip(data, ks))
        tag = hmac.new(self._mac_key, nonce + cipher, hashlib.sha256).digest()
        payload = {
            "v": 1,
            "n": base64.b64encode(nonce).decode("ascii"),
            "c": base64.b64encode(cipher).decode("ascii"),
            "t": base64.b64encode(tag).decode("ascii"),
        }
        return json.dumps(payload, separators=(",", ":")), 1

    def decrypt(self, stored_value: str, is_encrypted: int) -> str:
        if not is_encrypted:
            return stored_value
        if not self.enabled:
            raise RuntimeError(
                "Letter is encrypted in database, but ANGROCE_ENCRYPTION_KEY is missing."
            )
        obj = json.loads(stored_value)
        if obj.get("v") != 1:
            raise ValueError("Unsupported encrypted letter version.")
        nonce = base64.b64decode(obj["n"])
        cipher = base64.b64decode(obj["c"])
        tag = base64.b64decode(obj["t"])
        expected_tag = hmac.new(
            self._mac_key, nonce + cipher, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Encrypted letter integrity check failed (MAC mismatch).")
        ks = self._keystream(nonce, len(cipher))
        plain = bytes(a ^ b for a, b in zip(cipher, ks))
        return plain.decode("utf-8")


cipher = LetterCipher(ENCRYPTION_KEY_RAW)


# ==============================================================================
# TẦNG CƠ SỞ DỮ LIỆU SQLITE
# ==============================================================================


class LetterDatabase:
    """Quản lý kết nối, khởi tạo schema và thao tác an toàn trên SQLite."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = asyncio.Lock()
        self._ensure_parent_dir()
        self._init_schema()

    def _ensure_parent_dir(self) -> None:
        if self.db_path.parent and str(self.db_path.parent) not in ("", "."):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS letters (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_id INTEGER NOT NULL,
                    recipient_id INTEGER NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    unlock_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    notified_at TEXT,
                    opened_at TEXT,
                    status TEXT NOT NULL DEFAULT 'Sealed / Pending',
                    is_encrypted INTEGER NOT NULL DEFAULT 0,
                    delivery_attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_letters_due
                ON letters (unlock_at, notified_at, status);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_letters_sender
                ON letters (sender_id, id DESC);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_letters_recipient
                ON letters (recipient_id, id DESC);
                """
            )

    async def create_letter(
        self,
        sender_id: int,
        recipient_id: int,
        subject: str,
        body: str,
        unlock_at_iso: str,
        created_at_iso: str,
    ) -> int:
        enc_subject, enc_flag_s = cipher.encrypt(subject)
        enc_body, enc_flag_b = cipher.encrypt(body)
        is_encrypted = 1 if (enc_flag_s or enc_flag_b) else 0

        async with self._lock:
            def _insert() -> int:
                with self._connect() as conn:
                    cur = conn.execute(
                        """
                        INSERT INTO letters (
                            sender_id, recipient_id, subject, body,
                            unlock_at, created_at, notified_at, opened_at,
                            status, is_encrypted, delivery_attempts, last_error
                        ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, 0, NULL);
                        """,
                        (
                            sender_id,
                            recipient_id,
                            enc_subject,
                            enc_body,
                            unlock_at_iso,
                            created_at_iso,
                            STATUS_SEALED,
                            is_encrypted,
                        ),
                    )
                    return int(cur.lastrowid)

            return await asyncio.to_thread(_insert)

    async def get_letter(self, letter_id: int) -> Optional[dict]:
        async with self._lock:
            def _fetch() -> Optional[dict]:
                with self._connect() as conn:
                    row = conn.execute(
                        "SELECT * FROM letters WHERE id = ?;", (letter_id,)
                    ).fetchone()
                    return dict(row) if row else None

            return await asyncio.to_thread(_fetch)

    async def list_letters_for_user(self, user_id: int, limit: int = 20) -> list[dict]:
        async with self._lock:
            def _fetch() -> list[dict]:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT
                            id, sender_id, recipient_id, subject,
                            unlock_at, created_at, notified_at, opened_at,
                            status, is_encrypted
                        FROM letters
                        WHERE sender_id = ? OR recipient_id = ?
                        ORDER BY id DESC
                        LIMIT ?;
                        """,
                        (user_id, user_id, limit),
                    ).fetchall()
                    return [dict(r) for r in rows]

            return await asyncio.to_thread(_fetch)

    async def get_due_unnotified_letters(self, now_iso: str) -> list[dict]:
        async with self._lock:
            def _fetch() -> list[dict]:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT * FROM letters
                        WHERE notified_at IS NULL
                          AND unlock_at <= ?
                        ORDER BY unlock_at ASC, id ASC;
                        """,
                        (now_iso,),
                    ).fetchall()
                    return [dict(r) for r in rows]

            return await asyncio.to_thread(_fetch)

    async def get_notified_letter_ids(self) -> list[int]:
        async with self._lock:
            def _fetch() -> list[int]:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT id FROM letters
                        WHERE notified_at IS NOT NULL
                        ORDER BY id DESC
                        LIMIT 500;
                        """
                    ).fetchall()
                    return [int(r["id"]) for r in rows]

            return await asyncio.to_thread(_fetch)

    async def mark_notified(self, letter_id: int, notified_at_iso: str) -> None:
        async with self._lock:
            def _update() -> None:
                with self._connect() as conn:
                    conn.execute(
                        """
                        UPDATE letters
                        SET notified_at = COALESCE(notified_at, ?),
                            status = CASE
                                WHEN status = 'Unlocked' THEN 'Unlocked'
                                ELSE ?
                            END,
                            last_error = NULL
                        WHERE id = ?;
                        """,
                        (notified_at_iso, STATUS_DELIVERED, letter_id),
                    )

            await asyncio.to_thread(_update)

    async def record_delivery_failure(self, letter_id: int, error_msg: str) -> None:
        trimmed = error_msg[:400]
        async with self._lock:
            def _update() -> None:
                with self._connect() as conn:
                    conn.execute(
                        """
                        UPDATE letters
                        SET delivery_attempts = delivery_attempts + 1,
                            last_error = ?
                        WHERE id = ? AND notified_at IS NULL;
                        """,
                        (trimmed, letter_id),
                    )

            await asyncio.to_thread(_update)

    async def mark_opened(self, letter_id: int, opened_at_iso: str) -> None:
        async with self._lock:
            def _update() -> None:
                with self._connect() as conn:
                    conn.execute(
                        """
                        UPDATE letters
                        SET opened_at = COALESCE(opened_at, ?),
                            status = ?
                        WHERE id = ?;
                        """,
                        (opened_at_iso, STATUS_UNLOCKED, letter_id),
                    )

            await asyncio.to_thread(_update)

    async def delete_letter_if_allowed(self, letter_id: int, sender_id: int, now_iso: str) -> tuple[bool, str]:
        """
        Chỉ cho phép người gửi xóa thư khi:
        - Thư tồn tại và thuộc về sender_id
        - Chưa được gửi thông báo (notified_at IS NULL)
        - Chưa đến thời điểm mở (unlock_at > now_iso)
        """
        async with self._lock:
            def _delete() -> tuple[bool, str]:
                with self._connect() as conn:
                    row = conn.execute(
                        "SELECT * FROM letters WHERE id = ?;", (letter_id,)
                    ).fetchone()
                    if not row:
                        return False, "not_found"
                    if int(row["sender_id"]) != sender_id:
                        return False, "not_sender"
                    if row["notified_at"] is not None:
                        return False, "already_notified"
                    if str(row["unlock_at"]) <= now_iso:
                        return False, "already_unlocked"
                    conn.execute("DELETE FROM letters WHERE id = ?;", (letter_id,))
                    return True, "deleted"

            return await asyncio.to_thread(_delete)


# ==============================================================================
# HỖ TRỢ THỜI GIAN, ĐỊNH DẠNG & HIỂN THỊ
# ==============================================================================


def now_vn() -> datetime:
    return datetime.now(DEFAULT_TZ)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(DEFAULT_TZ).isoformat()


def from_iso(iso_str: str) -> datetime:
    dt = datetime.fromisoformat(iso_str)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=DEFAULT_TZ)
    return dt.astimezone(DEFAULT_TZ)


def parse_unlock_input(raw_str: str) -> tuple[Optional[datetime], Optional[str]]:
    """
    Kiểm tra chuỗi thời gian theo định dạng YYYY-MM-DD HH:MM (múi giờ Asia/Ho_Chi_Minh).
    Không cho phép thời điểm trong quá khứ (phải lớn hơn thời điểm hiện tại ít nhất 1 phút).
    """
    cleaned = raw_str.strip()
    try:
        naive_dt = datetime.strptime(cleaned, TIME_FORMAT)
    except ValueError:
        return (
            None,
            "Invalid date format. Please use `YYYY-MM-DD HH:MM` in `Asia/Ho_Chi_Minh` (UTC+7), for example `2027-01-01 00:00`.",
        )

    aware_dt = naive_dt.replace(tzinfo=DEFAULT_TZ)
    current = now_vn().replace(second=0, microsecond=0)
    target = aware_dt.replace(second=0, microsecond=0)

    if target <= current:
        return (
            None,
            f"Unlock time must be in the future (current time in Asia/Ho_Chi_Minh is `{current.strftime(TIME_FORMAT)}`).",
        )

    return aware_dt, None


def format_countdown(target_dt: datetime, current_dt: Optional[datetime] = None) -> str:
    now = current_dt or now_vn()
    delta = target_dt - now
    total_seconds = int(delta.total_seconds())
    if total_seconds <= 0:
        return "Ready to open"
    days, rem = divmod(total_seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)

    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0 or not parts:
        parts.append(f"{minutes}m")
    return " ".join(parts)


def compute_display_status(row: dict, current_dt: Optional[datetime] = None) -> str:
    now = current_dt or now_vn()
    unlock_dt = from_iso(row["unlock_at"])
    stored_status = row.get("status") or STATUS_SEALED

    if stored_status == STATUS_UNLOCKED or row.get("opened_at"):
        return STATUS_UNLOCKED
    if row.get("notified_at") or stored_status == STATUS_DELIVERED:
        return STATUS_DELIVERED
    if unlock_dt <= now:
        return STATUS_READY
    return STATUS_SEALED


def safe_subject(row: dict) -> str:
    try:
        return cipher.decrypt(row["subject"], int(row.get("is_encrypted", 0)))
    except Exception:
        return "[Encrypted Letter]"


def build_base_embed(
    title: str,
    description: str = "",
    color: int = EMBED_COLOR,
) -> discord.Embed:
    embed = discord.Embed(
        title=title,
        description=description,
        color=color,
        timestamp=now_vn().astimezone(timezone.utc),
    )
    embed.set_footer(text=f"✦ {BRAND_NAME} — {TAGLINE} • Asia/Ho_Chi_Minh (UTC+7)")
    return embed


# ==============================================================================
# PERSISTENT UI VIEW: NÚT "OPEN LETTER"
# ==============================================================================


class OpenLetterButton(discord.ui.Button):
    def __init__(self, letter_id: int) -> None:
        super().__init__(
            label="Open Letter",
            style=discord.ButtonStyle.secondary,
            emoji="💌",
            custom_id=f"{CUSTOM_ID_PREFIX}{letter_id}",
        )
        self.letter_id = letter_id

    async def callback(self, interaction: discord.Interaction) -> None:
        await handle_open_letter_request(
            interaction=interaction,
            letter_id=self.letter_id,
            client=interaction.client,  # type: ignore[arg-type]
        )


class OpenLetterView(discord.ui.View):
    """Persistent View tồn tại qua các lần restart của bot."""

    def __init__(self, letter_id: int) -> None:
        super().__init__(timeout=None)
        self.letter_id = letter_id
        self.add_item(OpenLetterButton(letter_id))


# ==============================================================================
# LOGIC MỞ THƯ TẬP TRUNG (DÙNG CHUNG CHO /open VÀ NÚT OPEN LETTER)
# ==============================================================================


async def handle_open_letter_request(
    interaction: discord.Interaction,
    letter_id: int,
    client: "AngroceClient",
) -> None:
    """
    Kiểm tra nghiêm ngặt phía server trước khi hiển thị nội dung thư:
    1. Thư có tồn tại không.
    2. Người bấm / gọi lệnh có đúng là recipient_id không.
    3. Thời gian hiện tại đã đạt unlock_at chưa.
    """
    row = await client.db.get_letter(letter_id)
    if not row:
        embed = build_base_embed(
            title="🕯️ Letter Not Found",
            description=f"No sealed letter was found with ID `#{letter_id}`.",
            color=WARN_COLOR,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)
        return

    user_id = interaction.user.id
    recipient_id = int(row["recipient_id"])

    if user_id != recipient_id:
        embed = build_base_embed(
            title=" wax seal intact • Access Denied",
            description=(
                f"Letter `#{letter_id}` is addressed exclusively to <@{recipient_id}>.\n"
                "Angroce protects every sealed envelope behind its wax seal."
            ),
            color=WARN_COLOR,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)
        return

    unlock_dt = from_iso(row["unlock_at"])
    now = now_vn()

    if now < unlock_dt:
        countdown = format_countdown(unlock_dt, now)
        embed = build_base_embed(
            title=f"🌙 Letter #{letter_id} Is Still Sealed",
            description=(
                "This letter is still resting under its lunar wax seal.\n\n"
                f"**Unlocks at:** `{unlock_dt.strftime(TIME_FORMAT)}` (Asia/Ho_Chi_Minh)\n"
                f"**Countdown:** `{countdown}`"
            ),
            color=SEALED_COLOR,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)
        return

    # Đã đúng người nhận và đã đến hạn mở -> giải mã & hiển thị nội dung
    try:
        subject_text = cipher.decrypt(row["subject"], int(row.get("is_encrypted", 0)))
        body_text = cipher.decrypt(row["body"], int(row.get("is_encrypted", 0)))
    except Exception as exc:
        client.logger.error("Failed to decrypt letter #%s: %s", letter_id, exc)
        embed = build_base_embed(
            title="⚠️ Unable to Break Seal",
            description=(
                "The letter's content could not be decrypted. Please check the server's "
                "`ANGROCE_ENCRYPTION_KEY` configuration."
            ),
            color=WARN_COLOR,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)
        return

    opened_now_iso = to_iso(now)
    await client.db.mark_opened(letter_id, opened_now_iso)

    sender_id = int(row["sender_id"])
    sender_label = (
        f"Yourself (<@{sender_id}>)"
        if sender_id == recipient_id
        else f"<@{sender_id}>"
    )
    created_dt = from_iso(row["created_at"])

    # Giới hạn độ dài an toàn cho Discord Embed description (4096 ký tự)
    display_body = body_text
    if len(display_body) > 3500:
        display_body = display_body[:3497] + "..."

    embed = build_base_embed(
        title=f"✉️ {subject_text}",
        description=f"─── ✦ ───\n\n{display_body}\n\n─── ✦ ───",
        color=UNLOCKED_COLOR,
    )
    embed.add_field(name="Letter ID", value=f"`#{letter_id}`", inline=True)
    embed.add_field(name="From", value=sender_label, inline=True)
    embed.add_field(
        name="Unlocked At",
        value=f"`{unlock_dt.strftime(TIME_FORMAT)}`",
        inline=True,
    )
    embed.add_field(
        name="Written On",
        value=f"`{created_dt.strftime(TIME_FORMAT)}`",
        inline=True,
    )

    await interaction.response.send_message(embed=embed, ephemeral=True)


# ==============================================================================
# MODAL VIẾT THƯ (/write)
# ==============================================================================


class WriteLetterModal(discord.ui.Modal, title="ANGROCE • Seal a Letter"):
    letter_title = discord.ui.TextInput(
        label="Letter title",
        placeholder="A quiet note across time...",
        style=discord.TextStyle.short,
        required=True,
        max_length=150,
    )
    your_letter = discord.ui.TextInput(
        label="Your letter",
        placeholder="Write what you wish to say when the stars align...",
        style=discord.TextStyle.paragraph,
        required=True,
        max_length=3500,
    )

    def __init__(
        self,
        client: "AngroceClient",
        recipient: discord.User | discord.Member,
        unlock_dt: datetime,
    ) -> None:
        super().__init__()
        self.client = client
        self.recipient = recipient
        self.unlock_dt = unlock_dt

    async def on_submit(self, interaction: discord.Interaction) -> None:
        subject_val = self.letter_title.value.strip()
        body_val = self.your_letter.value.strip()

        if not subject_val or not body_val:
            await interaction.response.send_message(
                "Both **Letter title** and **Your letter** must contain text.",
                ephemeral=True,
            )
            return

        # Kiểm tra lại thời điểm mở ngay lúc submit để tránh trễ modal
        current = now_vn().replace(second=0, microsecond=0)
        target = self.unlock_dt.replace(second=0, microsecond=0)
        if target <= current:
            embed = build_base_embed(
                title="⏳ Time Has Already Passed",
                description=(
                    "The unlock time you selected is no longer in the future.\n"
                    f"Current time in `Asia/Ho_Chi_Minh`: `{current.strftime(TIME_FORMAT)}`."
                ),
                color=WARN_COLOR,
            )
            await interaction.response.send_message(embed=embed, ephemeral=True)
            return

        created_iso = to_iso(now_vn())
        unlock_iso = to_iso(self.unlock_dt)

        letter_id = await self.client.db.create_letter(
            sender_id=interaction.user.id,
            recipient_id=self.recipient.id,
            subject=subject_val,
            body=body_val,
            unlock_at_iso=unlock_iso,
            created_at_iso=created_iso,
        )

        # Tuyệt đối không hiển thị lại nội dung thư sau khi niêm phong
        recipient_display = (
            f"Yourself ({self.recipient.mention})"
            if self.recipient.id == interaction.user.id
            else self.recipient.mention
        )
        embed = build_base_embed(
            title="🕯️ Letter Sealed in the Post Archive",
            description=(
                "Your letter has been stamped with a wax seal and placed in the time vault.\n"
                "Its contents remain hidden until the scheduled moment arrives."
            ),
            color=SEALED_COLOR,
        )
        embed.add_field(name="Letter ID", value=f"`#{letter_id}`", inline=True)
        embed.add_field(name="Recipient", value=recipient_display, inline=True)
        embed.add_field(
            name="Unlocks At",
            value=f"`{self.unlock_dt.strftime(TIME_FORMAT)}`",
            inline=False,
        )

        await interaction.response.send_message(embed=embed, ephemeral=True)


# ==============================================================================
# DISCORD CLIENT & SCHEDULER GỬI THƯ TỰ ĐỘNG
# ==============================================================================


class AngroceClient(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)
        self.db = LetterDatabase(DB_PATH)
        self._delivery_lock = asyncio.Lock()
        self._views_registered = False
        self._commands_synced = False
        self.logger = self._setup_logger()

    @staticmethod
    def _setup_logger():
        import logging

        logger = logging.getLogger("angroce")
        if not logger.handlers:
            logger.setLevel(logging.INFO)
            handler = logging.StreamHandler(sys.stdout)
            formatter = logging.Formatter(
                "[%(asctime)s] [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        return logger

    async def register_persistent_views(self) -> None:
        """Đăng ký lại các OpenLetterView cho các thư đã được gửi thông báo."""
        letter_ids = await self.db.get_notified_letter_ids()
        for lid in letter_ids:
            self.add_view(OpenLetterView(lid))
        self.logger.info(
            "Registered %d persistent Open Letter view(s) after startup.",
            len(letter_ids),
        )

    async def setup_hook(self) -> None:
        self._register_slash_commands()
        await self.register_persistent_views()
        self._views_registered = True

    async def on_ready(self) -> None:
        self.logger.info(
            "Logged in as %s (ID: %s) — %s",
            self.user,
            self.user.id if self.user else "unknown",
            TAGLINE,
        )
        if not self._views_registered:
            await self.register_persistent_views()
            self._views_registered = True

        if not self._commands_synced:
            try:
                synced = await self.tree.sync()
                self._commands_synced = True
                self.logger.info("Synced %d slash command(s).", len(synced))
            except Exception as exc:
                self.logger.error("Failed to sync slash commands: %s", exc)

        # Kiểm tra và gửi bù ngay các thư đã đến hạn khi bot khởi động / reconnect
        await self.process_due_letters()

        # Khởi động scheduler định kỳ mỗi 60 giây nếu chưa chạy
        if not self.due_letters_loop.is_running():
            self.due_letters_loop.start()
            self.logger.info("Started 60-second due-letter scheduler.")

    async def on_resumed(self) -> None:
        self.logger.info("Discord gateway session resumed; checking due letters.")
        await self.process_due_letters()

    async def process_due_letters(self) -> None:
        """
        Quét các thư có unlock_at <= hiện tại và notified_at IS NULL.
        Có lock chống chạy trùng lặp và cô lập lỗi từng thư.
        """
        async with self._delivery_lock:
            now_str = to_iso(now_vn())
            due_rows = await self.db.get_due_unnotified_letters(now_str)
            if not due_rows:
                return

            self.logger.info("Found %d due unnotified letter(s).", len(due_rows))

            for row in due_rows:
                letter_id = int(row["id"])
                recipient_id = int(row["recipient_id"])
                sender_id = int(row["sender_id"])
                subject_text = safe_subject(row)
                unlock_dt = from_iso(row["unlock_at"])

                # Đăng ký persistent view trước để nút luôn sẵn sàng
                self.add_view(OpenLetterView(letter_id))

                try:
                    recipient_user = self.get_user(recipient_id)
                    if recipient_user is None:
                        recipient_user = await self.fetch_user(recipient_id)

                    sender_label = (
                        f"Yourself (<@{sender_id}>)"
                        if sender_id == recipient_id
                        else f"<@{sender_id}>"
                    )

                    dm_embed = build_base_embed(
                        title="🌙 A Letter Beyond Time Has Arrived",
                        description=(
                            "The stars have aligned and your sealed letter is ready to be opened."
                        ),
                        color=EMBED_COLOR,
                    )
                    dm_embed.add_field(
                        name="Letter ID", value=f"`#{letter_id}`", inline=True
                    )
                    dm_embed.add_field(name="From", value=sender_label, inline=True)
                    dm_embed.add_field(name="Title", value=subject_text, inline=False)
                    dm_embed.add_field(
                        name="Scheduled Unlock",
                        value=f"`{unlock_dt.strftime(TIME_FORMAT)}`",
                        inline=True,
                    )

                    view = OpenLetterView(letter_id)
                    await recipient_user.send(embed=dm_embed, view=view)

                    # Cập nhật notified_at ngay sau khi gửi DM thành công
                    await self.db.mark_notified(letter_id, to_iso(now_vn()))
                    self.logger.info(
                        "Delivered DM notification for letter #%d to user %d.",
                        letter_id,
                        recipient_id,
                    )

                except discord.Forbidden as exc:
                    # Người nhận tắt DM hoặc chặn bot -> giữ nguyên trạng thái chờ để thử lại
                    await self.db.record_delivery_failure(
                        letter_id, f"Forbidden (DMs closed/blocked): {exc}"
                    )
                    self.logger.warning(
                        "Could not DM recipient %d for letter #%d (DMs closed/blocked). Will retry.",
                        recipient_id,
                        letter_id,
                    )
                except discord.HTTPException as exc:
                    await self.db.record_delivery_failure(
                        letter_id, f"HTTPException ({exc.status}): {exc.text}"
                    )
                    self.logger.warning(
                        "Discord HTTP error sending letter #%d to %d: %s",
                        letter_id,
                        recipient_id,
                        exc,
                    )
                except Exception as exc:
                    await self.db.record_delivery_failure(
                        letter_id, f"Unexpected error: {exc}"
                    )
                    self.logger.error(
                        "Unexpected error delivering letter #%d: %s\n%s",
                        letter_id,
                        exc,
                        traceback.format_exc(),
                    )

    @tasks.loop(seconds=60)
    async def due_letters_loop(self) -> None:
        try:
            await self.process_due_letters()
        except Exception as exc:
            self.logger.error("Scheduler iteration error: %s", exc)

    @due_letters_loop.before_loop
    async def before_due_letters_loop(self) -> None:
        await self.wait_until_ready()

    def _register_slash_commands(self) -> None:
        client = self

        @self.tree.command(
            name="write",
            description="Write and seal a letter to be opened at a future time (Asia/Ho_Chi_Minh).",
        )
        @app_commands.describe(
            recipient="Discord user who will receive this letter (can be yourself)",
            unlock_at="Unlock time in YYYY-MM-DD HH:MM format (Asia/Ho_Chi_Minh, UTC+7)",
        )
        async def write_cmd(
            interaction: discord.Interaction,
            recipient: discord.User,
            unlock_at: str,
        ) -> None:
            parsed_dt, err_msg = parse_unlock_input(unlock_at)
            if err_msg or parsed_dt is None:
                embed = build_base_embed(
                    title="✉️ Invalid Unlock Time",
                    description=err_msg or "Please check your date format.",
                    color=WARN_COLOR,
                )
                await interaction.response.send_message(embed=embed, ephemeral=True)
                return

            modal = WriteLetterModal(
                client=client,
                recipient=recipient,
                unlock_dt=parsed_dt,
            )
            await interaction.response.send_modal(modal)

        @self.tree.command(
            name="letters",
            description="List your sent and received letters without revealing sealed content.",
        )
        async def letters_cmd(interaction: discord.Interaction) -> None:
            user_id = interaction.user.id
            rows = await client.db.list_letters_for_user(user_id=user_id, limit=15)

            if not rows:
                embed = build_base_embed(
                    title="📜 Your Letter Archive Is Empty",
                    description=(
                        "You have no sent or received letters yet.\n"
                        "Use `/write` to seal a letter for someone special—or for your future self."
                    ),
                    color=EMBED_COLOR,
                )
                await interaction.response.send_message(embed=embed, ephemeral=True)
                return

            now = now_vn()
            lines: list[str] = []
            for r in rows:
                lid = int(r["id"])
                sender_id = int(r["sender_id"])
                recipient_id = int(r["recipient_id"])
                title_txt = safe_subject(r)
                unlock_dt = from_iso(r["unlock_at"])
                status_txt = compute_display_status(r, now)
                countdown_txt = format_countdown(unlock_dt, now)

                if sender_id == user_id and recipient_id == user_id:
                    role_txt = "Self → Self"
                elif sender_id == user_id:
                    role_txt = f"To <@{recipient_id}>"
                else:
                    role_txt = f"From <@{sender_id}>"

                lines.append(
                    f"**`#{lid}`** • **{title_txt}**\n"
                    f"┗ {role_txt} • Unlocks: `{unlock_dt.strftime(TIME_FORMAT)}` (`{countdown_txt}`) • *{status_txt}*"
                )

            embed = build_base_embed(
                title="📜 Letters Archive (Sealed Titles Only)",
                description="\n\n".join(lines),
                color=EMBED_COLOR,
            )
            await interaction.response.send_message(embed=embed, ephemeral=True)

        @self.tree.command(
            name="open",
            description="Open a letter by its ID once its unlock time has arrived.",
        )
        @app_commands.describe(letter_id="Numeric ID of the letter you received")
        async def open_cmd(
            interaction: discord.Interaction,
            letter_id: app_commands.Range[int, 1, 999999999],
        ) -> None:
            await handle_open_letter_request(
                interaction=interaction,
                letter_id=int(letter_id),
                client=client,
            )

        @self.tree.command(
            name="delete",
            description="Delete a letter you sent before it is notified or reaches its unlock time.",
        )
        @app_commands.describe(letter_id="Numeric ID of your unnotified sealed letter")
        async def delete_cmd(
            interaction: discord.Interaction,
            letter_id: app_commands.Range[int, 1, 999999999],
        ) -> None:
            now_str = to_iso(now_vn())
            ok, reason = await client.db.delete_letter_if_allowed(
                letter_id=int(letter_id),
                sender_id=interaction.user.id,
                now_iso=now_str,
            )

            if ok:
                embed = build_base_embed(
                    title="🗑️ Sealed Letter Recalled",
                    description=f"Letter `#{letter_id}` has been removed before delivery.",
                    color=EMBED_COLOR,
                )
            elif reason == "not_found":
                embed = build_base_embed(
                    title="🕯️ Letter Not Found",
                    description=f"No letter found with ID `#{letter_id}`.",
                    color=WARN_COLOR,
                )
            elif reason == "not_sender":
                embed = build_base_embed(
                    title="🚫 Permission Denied",
                    description=f"Only the sender of letter `#{letter_id}` can delete it.",
                    color=WARN_COLOR,
                )
            elif reason == "already_notified":
                embed = build_base_embed(
                    title="🔒 Already Dispatched",
                    description=(
                        f"Letter `#{letter_id}` has already been notified and can no longer be deleted."
                    ),
                    color=WARN_COLOR,
                )
            else:
                embed = build_base_embed(
                    title="🔒 Unlock Time Reached",
                    description=(
                        f"Letter `#{letter_id}` has already reached its unlock time and cannot be deleted."
                    ),
                    color=WARN_COLOR,
                )

            await interaction.response.send_message(embed=embed, ephemeral=True)

        @self.tree.command(
            name="help",
            description="Show the ANGROCE vintage post guide and commands.",
        )
        async def help_cmd(interaction: discord.Interaction) -> None:
            embed = build_base_embed(
                title=f"✉️ {BRAND_NAME} — {TAGLINE}",
                description=(
                    "A gentle time-capsule post bot for sealed letters to others or your future self.\n"
                    "Default timezone: **`Asia/Ho_Chi_Minh` (UTC+7)** • Format: **`YYYY-MM-DD HH:MM`**"
                ),
                color=EMBED_COLOR,
            )
            embed.add_field(
                name="`/write <recipient> <unlock_at>`",
                value="Choose a recipient (or yourself) and unlock time, then fill out the modal with **Letter title** and **Your letter**.",
                inline=False,
            )
            embed.add_field(
                name="`/letters`",
                value="View your sent and received letters, unlock times, and statuses without exposing sealed bodies.",
                inline=False,
            )
            embed.add_field(
                name="`/open <letter_id>`",
                value="Open a letter addressed to you once its unlock time has arrived (also works via the **Open Letter** button in DM).",
                inline=False,
            )
            embed.add_field(
                name="`/delete <letter_id>`",
                value="Recall a letter you sent before it is notified or reaches its unlock time.",
                inline=False,
            )
            embed.add_field(
                name="Seal & Privacy Rules",
                value=(
                    "• Neither sender nor recipient can read sealed contents early.\n"
                    "• Only the designated recipient can open a letter after `unlock_at`.\n"
                    "• If the bot was offline at unlock time, it delivers overdue DMs upon recovery."
                ),
                inline=False,
            )
            await interaction.response.send_message(embed=embed, ephemeral=True)


# ==============================================================================
# ĐIỂM KHỞI CHẠY CHÍNH
# ==============================================================================


def main() -> None:
    if not DISCORD_TOKEN:
        print(
            "ERROR: Missing DISCORD_TOKEN environment variable.\n"
            "Set DISCORD_TOKEN in your environment or hosting Secrets before running angroce.py.",
            file=sys.stderr,
        )
        sys.exit(1)

    client = AngroceClient()

    @client.tree.error
    async def on_app_command_error(
        interaction: discord.Interaction,
        error: app_commands.AppCommandError,
    ) -> None:
        client.logger.error("Slash command error: %s", error)
        msg = "Something went wrong while processing your request. Please try again."
        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)

    client.run(DISCORD_TOKEN, log_handler=None)


if __name__ == "__main__":
    main()
