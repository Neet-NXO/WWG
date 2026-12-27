//! 写 zip，只做用得到的：文件不多，整个放在内存里。
use flate2::{Compression, Crc, write::DeflateEncoder};
use std::io::Write;
use wwg_base::unix_ms;

pub struct Zip {
    out: Vec<u8>,
    /// 末尾的目录。
    dir: Vec<u8>,
    count: u16,
    /// 修改时间，MS-DOS 的格式，UTC。
    time: [u8; 4],
}
impl Zip {
    pub fn new() -> Zip {
        let s = unix_ms() / 1000;
        let ((y, m, d), s) = (wwg_carrier::date(s / 86_400), s % 86_400);
        let time = (s / 3600) << 11 | (s / 60 % 60) << 5 | ((s % 60) / 2);
        let day = (y - 1980) << 9 | m << 5 | d;
        Zip { out: vec![], dir: vec![], count: 0, time: ((day << 16 | time) as u32).to_le_bytes() }
    }
    pub fn add(&mut self, name: &str, data: &[u8]) {
        let mut e = DeflateEncoder::new(vec![], Compression::default());
        let packed = e.write_all(data).and_then(|()| e.finish()).expect("写进内存不会失败");
        let mut crc = Crc::new();
        crc.update(data);
        // 要求的版本 2.0；文件名是 UTF-8；deflate。
        let mut head = vec![20, 0, 0, 8, 8, 0];
        head.extend(self.time);
        for x in [crc.sum(), packed.len() as u32, data.len() as u32] {
            head.extend(x.to_le_bytes());
        }
        head.extend((name.len() as u16).to_le_bytes());
        head.extend([0, 0]);
        let at = self.out.len() as u32;
        for part in [&b"PK\x03\x04"[..], &head[..], name.as_bytes(), &packed] {
            self.out.extend(part);
        }
        // 由 Unix 写的，权限 0600 的普通文件：解开以后只有自己可读。
        for part in [&b"PK\x01\x02\x14\x03"[..], &head[..], &[0; 6], &(0o100_600u32 << 16).to_le_bytes(), &at.to_le_bytes(), name.as_bytes()] {
            self.dir.extend(part);
        }
        self.count += 1;
    }
    pub fn finish(mut self) -> Vec<u8> {
        let (at, len, n) = (self.out.len() as u32, self.dir.len() as u32, self.count.to_le_bytes());
        self.out.append(&mut self.dir);
        for part in [&b"PK\x05\x06\0\0\0\0"[..], &n[..], &n, &len.to_le_bytes(), &at.to_le_bytes(), &[0, 0]] {
            self.out.extend(part);
        }
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// 用现成的程序解开核对，没有装就跳过。
    #[test]
    fn others_can_open_it() {
        let mut z = Zip::new();
        let long = "很长的一段。".repeat(20_000);
        z.add("一.txt", long.as_bytes());
        z.add("b/empty.json", b"");
        let (dir, all) = (std::env::temp_dir().join(format!("wwg-zip-{}", std::process::id())), z.finish());
        assert!(all.len() < long.len() / 50);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x.zip"), &all).unwrap();
        let code = "import sys,zipfile,time; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; i=z.infolist(); \
                    print([x.filename for x in i], [x.file_size for x in i], oct(i[0].external_attr>>16), abs(time.mktime(i[0].date_time+(0,0,0))-time.mktime(time.gmtime()))<100)";
        if let Ok(o) = std::process::Command::new("python3").args(["-c", code]).arg(dir.join("x.zip")).output() {
            let want = format!("['一.txt', 'b/empty.json'] [{}, 0] 0o100600 True", long.len());
            assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), want, "{}", String::from_utf8_lossy(&o.stderr));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
