cp /lab/* /tmp/ ; cd /tmp
o=/out
file report.pdf > $o/file.sample 2>&1
strings -a -n 6 radio.bin > $o/strings.sample 2>&1
exiftool holiday.jpg > $o/exiftool.sample 2>&1
binwalk boat.png > $o/binwalk.sample 2>&1
zsteg quiet.png > $o/zsteg.sample 2>&1
steghide extract -sf cat.jpg -p tulip -xf out.txt -f > $o/steghide.sample 2>&1; cat out.txt >> $o/steghide.sample
tshark -r web.pcap -q -Y http.request -T fields -e http.host -e http.request.uri > $o/tshark.sample 2>/dev/null
rz-bin -zz door | head -30 > $o/rizin.sample
objdump -d -M intel vault > $o/objdump.sample
pngcheck -v -t card.png > $o/pngcheck.sample 2>&1
sqlite3 -readonly shop.db .dump > $o/sqlite.sample 2>&1
pdftotext notes.pdf - > $o/pdftotext.sample 2>&1
readelf -s -W keys > $o/readelf.sample 2>&1
analyzeHeadless /tmp p -import gate -scriptPath /sup -postScript DecompileAll.java -deleteProject > g.txt 2>&1
cat g.txt
# ghidra.sample is the C code only: the text between 'DecompileAll.java>' and '(GhidraScript)'.
