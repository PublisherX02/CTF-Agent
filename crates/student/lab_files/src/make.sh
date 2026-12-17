set -e
cd /out
for n in door vault gate keys; do gcc -O0 -nostdlib -static -fno-stack-protector -fcf-protection=none -o $n /src/$n.c; strip --strip-debug $n; done
python3 -I - <<'PY'
import struct
from PIL import Image
im = Image.new("RGB", (160, 120))
im.putdata([((x*5) % 256, (y*8) % 256, ((x+y)*3) % 256) for y in range(120) for x in range(160)])
im.save("cat.jpg", quality=90)
im.save("holiday.jpg", quality=92)
def cks(b):
    s = sum(struct.unpack("!%dH" % (len(b)//2), b + b"\0"*(len(b)%2))) if len(b)%2==0 else sum(struct.unpack("!%dH" % ((len(b)+1)//2), b+b"\0"))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def pkt(src, dst, sp, dp, seq, ack, flags, data):
    t = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, flags, 65535, 0, 0) + data
    pseudo = bytes(src) + bytes(dst) + struct.pack("!BBH", 0, 6, len(t))
    t = t[:16] + struct.pack("!H", cks(pseudo + t)) + t[18:]
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(t), 1, 0, 64, 6, 0, bytes(src), bytes(dst)))
    ip[10:12] = struct.pack("!H", cks(bytes(ip)))
    return bytes([2,0,0,0,0,2, 2,0,0,0,0,1, 8,0]) + bytes(ip) + t
c, s = (10,0,0,5), (10,0,0,9)
frames = []
cs, ss = 1000, 5000
frames += [pkt(c,s,40000,80,cs,0,2,b""), pkt(s,c,80,40000,ss,cs+1,0x12,b""), pkt(c,s,40000,80,cs+1,ss+1,0x10,b"")]
cs += 1; ss += 1
for path in [b"/index.html", b"/style.css", b"/learn%7Bseen_on_the_wire%7D"]:
    req = b"GET " + path + b" HTTP/1.1\r\nHost: shop.example\r\n\r\n"
    res = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    frames.append(pkt(c,s,40000,80,cs,ss,0x18,req)); cs += len(req)
    frames.append(pkt(s,c,80,40000,ss,cs,0x18,res)); ss += len(res)
with open("web.pcap","wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        f.write(struct.pack("<IIII", 1700000000+i, 0, len(fr), len(fr)) + fr)
PY
python3 -I - <<'PY'
import io, zipfile
from PIL import Image
base = Image.new("RGB", (64, 48))
base.putdata([((x*3) % 256, (y*5) % 256, (x*y) % 256) for y in range(48) for x in range(64)])
b = io.BytesIO(); base.save(b, "PNG")
z = io.BytesIO()
with zipfile.ZipFile(z, "w") as zf: zf.writestr("cargo.txt", "learn{binwalk_saw_the_zip}\n")
open("boat.png", "wb").write(b.getvalue() + z.getvalue())
msg = b"learn{zsteg_reads_low_bits}\0"
bits = [(c >> (7 - i)) & 1 for c in msg for i in range(8)]
px = [list(p) for p in base.getdata()]
flat = [v for p in px for v in p]
for i, bit in enumerate(bits): flat[i] = (flat[i] & 0xfe) | bit
im = Image.new("RGB", base.size); im.putdata([tuple(flat[i:i+3]) for i in range(0, len(flat), 3)]); im.save("quiet.png")
PY
exiftool -q -overwrite_original -Comment="learn{look_at_the_tags}" -Artist="Practice Cat" holiday.jpg
printf 'learn{passphrase_opens_it}\n' > secret.txt
steghide embed -q -f -cf cat.jpg -ef secret.txt -p tulip
rm secret.txt
python3 -I /src/more.py
ls -l
