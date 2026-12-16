//! RAID 5 recovery when one of three disks is missing: the missing disk is the XOR of the other
//! two, so with two same-size images the third can be rebuilt. The disk order, the parity layout
//! and the chunk size are unknown, so each combination is tried on the first few megabytes and the
//! one that gives a readable partition table or file system wins. Images are streamed, never
//! read whole.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    LeftSymmetric,
    LeftAsymmetric,
    RightSymmetric,
    RightAsymmetric,
}

impl Algo {
    fn name(self) -> &'static str {
        match self {
            Algo::LeftSymmetric => "left-symmetric",
            Algo::LeftAsymmetric => "left-asymmetric",
            Algo::RightSymmetric => "right-symmetric",
            Algo::RightAsymmetric => "right-asymmetric",
        }
    }
}

/// `order[k]` says which source sits at disk position k: 0 = first image, 1 = second image,
/// 2 = the rebuilt (XOR) disk.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub order: [u8; 3],
    pub algo: Algo,
    pub chunk: u64,
}

impl Layout {
    pub fn describe(&self) -> String {
        let names = ["first image", "second image", "rebuilt third disk"];
        let o: Vec<&str> = self.order.iter().map(|&i| names[i as usize]).collect();
        format!(
            "disk order [{}], {} parity, {} KiB chunks",
            o.join(", "),
            self.algo.name(),
            self.chunk / 1024
        )
    }
}

const N: u64 = 3;

/// (disk position holding the data chunk, row) for logical chunk `l`.
fn locate(l: u64, algo: Algo) -> (usize, u64) {
    let row = l / (N - 1);
    let d = l % (N - 1);
    let (parity, symmetric) = match algo {
        Algo::LeftSymmetric => ((N - 1) - (row % N), true),
        Algo::LeftAsymmetric => ((N - 1) - (row % N), false),
        Algo::RightSymmetric => (row % N, true),
        Algo::RightAsymmetric => (row % N, false),
    };
    let disk = if symmetric {
        (parity + 1 + d) % N
    } else if d < parity {
        d
    } else {
        d + 1
    };
    (disk as usize, row)
}

struct Disks {
    a: File,
    b: File,
    len: u64,
}

impl Disks {
    fn open(a: &Path, b: &Path) -> std::io::Result<Disks> {
        let (fa, fb) = (File::open(a)?, File::open(b)?);
        let len = fa.metadata()?.len().min(fb.metadata()?.len());
        Ok(Disks { a: fa, b: fb, len })
    }

    fn read(&mut self, source: u8, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
        buf.fill(0);
        match source {
            0 => read_at(&mut self.a, off, buf),
            1 => read_at(&mut self.b, off, buf),
            _ => {
                let mut t = vec![0u8; buf.len()];
                read_at(&mut self.a, off, buf)?;
                read_at(&mut self.b, off, &mut t)?;
                for (x, y) in buf.iter_mut().zip(t) {
                    *x ^= y;
                }
                Ok(())
            }
        }
    }

    /// Logical bytes `[0, want)` of the array under `lay`.
    fn logical(&mut self, lay: &Layout, want: u64) -> std::io::Result<Vec<u8>> {
        let mut out = vec![0u8; want as usize];
        let mut l = 0u64;
        while l * lay.chunk < want {
            let (disk, row) = locate(l, lay.algo);
            let off = row * lay.chunk;
            if off + lay.chunk > self.len {
                break;
            }
            let s = (l * lay.chunk) as usize;
            let e = ((l + 1) * lay.chunk).min(want) as usize;
            let mut buf = vec![0u8; lay.chunk as usize];
            self.read(lay.order[disk], off, &mut buf)?;
            out[s..e].copy_from_slice(&buf[..e - s]);
            l += 1;
        }
        Ok(out)
    }
}

fn read_at(f: &mut File, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
    f.seek(SeekFrom::Start(off))?;
    let mut got = 0;
    while got < buf.len() {
        let n = f.read(&mut buf[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(())
}

/// Follow the ext superblock to the first group's inode table and check that inode 2 (the root)
/// is a directory.
fn ext_root_is_directory(buf: &[u8], base: usize) -> bool {
    let u32at = |o: usize| {
        buf.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let u16at = |o: usize| buf.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let sb = base + 1024;
    let (Some(log), Some(first), Some(isize)) = (u32at(sb + 24), u32at(sb + 20), u16at(sb + 88))
    else {
        return false;
    };
    if log > 6 || !(128..=1024).contains(&isize) {
        return false;
    }
    let bs = 1024usize << log;
    let gdt = base + (first as usize + 1) * bs;
    let Some(table) = u32at(gdt + 8) else {
        return false;
    };
    let ino = base + table as usize * bs + isize as usize;
    matches!(u16at(ino), Some(m) if m & 0xF000 == 0x4000) && u16at(ino + 26).unwrap_or(0) >= 2
}

/// How many independent signs of a real disk layout `buf` shows (0 = none).
fn fs_score(buf: &[u8]) -> u32 {
    let at = |o: usize, n: usize| buf.get(o..o + n);
    let fs_at = |base: usize| -> u32 {
        let mut s = 0;
        if at(base + 1080, 2) == Some(&[0x53, 0xEF][..]) {
            s += 2; // ext2/3/4 superblock magic
            if ext_root_is_directory(buf, base) {
                // The root inode lives far from the superblock, so a wrong chunk size or disk
                // order rarely gets this right by chance.
                s += 4;
            }
        }
        if at(base + 3, 8) == Some(&b"NTFS    "[..]) {
            s += 2;
        }
        if at(base + 82, 5) == Some(&b"FAT32"[..]) || at(base + 54, 5) == Some(&b"FAT16"[..]) {
            s += 2;
        }
        s
    };
    let mut score = fs_at(0);
    if at(510, 2) == Some(&[0x55, 0xAA][..]) {
        score += 1;
        for k in 0..4 {
            let e = 446 + 16 * k;
            if let Some(p) = at(e, 16) {
                let lba = u32::from_le_bytes([p[8], p[9], p[10], p[11]]) as usize;
                let size = u32::from_le_bytes([p[12], p[13], p[14], p[15]]);
                if lba > 0 && size > 0 && p[4] != 0 {
                    score += fs_at(lba * 512);
                }
            }
        }
    }
    if at(512, 8) == Some(&b"EFI PART"[..]) {
        score += 1;
    }
    score
}

pub struct Found {
    pub layout: Layout,
    pub score: u32,
}

/// Try every disk order, parity layout and chunk size on the first 8 MiB.
pub fn find_layout(a: &Path, b: &Path) -> std::io::Result<Option<Found>> {
    let mut disks = Disks::open(a, b)?;
    let perms: [[u8; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let algos = [
        Algo::LeftSymmetric,
        Algo::LeftAsymmetric,
        Algo::RightSymmetric,
        Algo::RightAsymmetric,
    ];
    let chunks: [u64; 8] = [512, 64, 128, 256, 32, 16, 8, 4].map(|k| k * 1024);
    let want = 8 << 20;
    let mut best: Option<Found> = None;
    for &chunk in &chunks {
        for &algo in &algos {
            for &order in &perms {
                let layout = Layout { order, algo, chunk };
                let buf = disks.logical(&layout, want)?;
                let score = fs_score(&buf);
                if score > best.as_ref().map_or(0, |b| b.score) {
                    best = Some(Found { layout, score });
                }
            }
        }
    }
    Ok(best)
}

/// Write the rebuilt array to `dest`; returns its size.
pub fn assemble(a: &Path, b: &Path, lay: &Layout, dest: &Path) -> std::io::Result<u64> {
    let mut disks = Disks::open(a, b)?;
    let rows = disks.len / lay.chunk;
    let mut out = std::io::BufWriter::new(File::create(dest)?);
    let mut buf = vec![0u8; lay.chunk as usize];
    let total = rows * (N - 1);
    for l in 0..total {
        let (disk, row) = locate(l, lay.algo);
        disks.read(lay.order[disk], row * lay.chunk, &mut buf)?;
        out.write_all(&buf)?;
    }
    out.flush()?;
    Ok(total * lay.chunk)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spread `logical` over three disks (the inverse of `locate`), parity = XOR of the row's data.
    fn stripe(logical: &[u8], lay: &Layout) -> [Vec<u8>; 3] {
        let c = lay.chunk as usize;
        let chunks = logical.len() / c;
        let rows = chunks / 2;
        let mut d = [
            vec![0u8; rows * c],
            vec![0u8; rows * c],
            vec![0u8; rows * c],
        ];
        for l in 0..(rows * 2) as u64 {
            let (disk, row) = locate(l, lay.algo);
            let s = l as usize * c;
            let o = row as usize * c;
            d[disk][o..o + c].copy_from_slice(&logical[s..s + c]);
        }
        for row in 0..rows {
            let o = row * c;
            // parity chunk of this row = XOR of the other two disks' chunks
            let mut parity_disk = 0;
            for l in [row as u64 * 2, row as u64 * 2 + 1] {
                let (disk, _) = locate(l, lay.algo);
                parity_disk += disk;
            }
            let p = 3 - parity_disk; // 0+1+2 = 3
            let others: Vec<usize> = (0..3).filter(|&k| k != p).collect();
            for i in 0..c {
                d[p][o + i] = d[others[0]][o + i] ^ d[others[1]][o + i];
            }
        }
        d
    }

    fn fake_disk() -> Vec<u8> {
        let mut v: Vec<u8> = (0..4u32 << 20)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        // MBR with one Linux partition at sector 2048 (1 MiB), ext superblock magic inside it.
        v[510] = 0x55;
        v[511] = 0xAA;
        let e = 446;
        v[e + 4] = 0x83;
        v[e + 8..e + 12].copy_from_slice(&2048u32.to_le_bytes());
        v[e + 12..e + 16].copy_from_slice(&4096u32.to_le_bytes());
        let base = 1 << 20;
        v[base + 1080] = 0x53;
        v[base + 1081] = 0xEF;
        // superblock: 4 KiB blocks (log 2), first data block 0, 256-byte inodes
        v[base + 1024 + 24..base + 1024 + 28].copy_from_slice(&2u32.to_le_bytes());
        v[base + 1024 + 20..base + 1024 + 24].copy_from_slice(&0u32.to_le_bytes());
        v[base + 1024 + 88..base + 1024 + 90].copy_from_slice(&256u16.to_le_bytes());
        // group descriptor in block 1 points the inode table at block 40 (160 KiB into the partition)
        v[base + 4096 + 8..base + 4096 + 12].copy_from_slice(&40u32.to_le_bytes());
        // inode 2: a directory with 2 links
        let ino = base + 40 * 4096 + 256;
        v[ino..ino + 2].copy_from_slice(&0x41EDu16.to_le_bytes());
        v[ino + 26..ino + 28].copy_from_slice(&2u16.to_le_bytes());
        v
    }

    #[test]
    fn the_layout_is_found_from_two_of_three_disks_and_the_array_rebuilt() {
        let logical = fake_disk();
        let lay = Layout {
            order: [1, 2, 0],
            algo: Algo::LeftSymmetric,
            chunk: 64 * 1024,
        };
        let disks = stripe(&logical, &lay);
        // sources: 0 = disk at position 2, 1 = disk at position 0; the rebuilt one is position 1
        let dir = std::env::temp_dir().join(format!("raidtest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (pa, pb, out) = (dir.join("a"), dir.join("b"), dir.join("out"));
        std::fs::write(&pa, &disks[2]).unwrap();
        std::fs::write(&pb, &disks[0]).unwrap();
        let f = find_layout(&pa, &pb).unwrap().expect("a layout fits");
        assert!(f.score >= 7, "score {}", f.score);
        let n = assemble(&pa, &pb, &f.layout, &out).unwrap();
        let got = std::fs::read(&out).unwrap();
        assert_eq!(n as usize, got.len());
        assert_eq!(
            &got[..logical.len()],
            &logical[..],
            "{}",
            f.layout.describe()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
