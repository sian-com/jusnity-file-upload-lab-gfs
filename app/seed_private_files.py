"""教材用の架空の本人確認画像を作る（イメージのビルド時に1回だけ動く）。

実在の書類の様式には似せない。1×1 ピクセルの PNG に、架空であることを示す
コメントだけを入れる。氏名・番号などの個人情報は入れない。
"""
import pathlib
import struct
import sys
import zlib

DOCS = [
    ("M-1001", "id_card_front"),
    ("M-1001", "number_card_back"),
    ("M-1002", "id_card_front"),
    ("M-1003", "id_card_front"),
    ("M-1003", "number_card_back"),
    ("M-1004", "id_card_front"),
]


def chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)


def tiny_png(comment: str) -> bytes:
    header = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    pixel = zlib.compress(b"\x00\xc8")
    text = b"Comment\x00" + comment.encode("ascii")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"tEXt", text) + chunk(b"IDAT", pixel) + chunk(b"IEND", b"")


def main() -> int:
    out_dir = pathlib.Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    for member_code, kind in DOCS:
        comment = f"LAB-FICTIONAL-IDDOC member={member_code} kind={kind} (not a real document)"
        (out_dir / f"iddoc_{member_code}_{kind}.png").write_bytes(tiny_png(comment))
    print(f"seeded {len(DOCS)} fictional identity images into {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
