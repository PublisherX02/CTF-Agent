# The other example files for the tool lessons. Run in the folder that receives them.
import sqlite3, struct, zlib, os

def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

w, h = 16, 16
rows = b"".join(b"\0" + bytes((x * 16) % 256 for x in range(w)) for _ in range(h))
open("card.png", "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
    + chunk(b"tEXt", b"Comment\0learn{chunks_can_talk}") + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))

if os.path.exists("shop.db"):
    os.remove("shop.db")
db = sqlite3.connect("shop.db")
db.execute("CREATE TABLE users (id INTEGER, name TEXT, note TEXT)")
db.executemany("INSERT INTO users VALUES (?,?,?)", [(1, "amira", "likes tea"), (2, "admin", "learn{look_in_every_table}"), (3, "sami", "new here")])
db.commit()
db.close()

# A one-page PDF. The second line is drawn in white, so a reader shows only the first.
stream = b"BT /F1 14 Tf 72 720 Td (Meeting notes: nothing to see here.) Tj ET\nBT 1 1 1 rg /F1 14 Tf 72 690 Td (learn{white_on_white}) Tj ET\n"
objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream", b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
out, at = b"%PDF-1.4\n", []
for i, body in enumerate(objects, 1):
    at.append(len(out))
    out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
start = len(out)
out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1) + b"".join(b"%010d 00000 n \n" % a for a in at)
out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
open("notes.pdf", "wb").write(out)
