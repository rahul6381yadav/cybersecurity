import time

used_message_ids = set()


def generate_timestamp() -> int:
    return int(time.time())


def is_timestamp_in_window(timestamp: int, window_seconds: int = 30) -> bool:
    current = int(time.time())
    return abs(current - int(timestamp)) < int(window_seconds)


def is_replay(message_id) -> bool:
    return message_id in used_message_ids


def mark_timestamp_used(message_id) -> None:
    used_message_ids.add(message_id)


def reset_timestamps() -> None:
    used_message_ids.clear()
