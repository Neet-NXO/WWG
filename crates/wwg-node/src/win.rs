//! Windows 的目录与命名管道，都只允许管理员和系统访问。
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath};
use windows_sys::core::GUID;

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// 系统目录。不用环境变量：普通用户能改动自己的环境变量，提权后的程序会照样继承。
fn folder(id: &GUID) -> io::Result<PathBuf> {
    let mut p = null_mut();
    // 安全性：成功时 p 指向以零结尾的字符串；不论成败都要由调用者释放。
    unsafe {
        let r = SHGetKnownFolderPath(id, 0, null_mut(), &mut p);
        let len = (0..).take_while(|&i| r == 0 && *p.add(i) != 0).count();
        let s = std::ffi::OsString::from_wide(if r == 0 { std::slice::from_raw_parts(p, len) } else { &[] });
        CoTaskMemFree(p.cast());
        if r == 0 { Ok(s.into()) } else { Err(io::Error::other(format!("找不到系统目录（{r:#x}）"))) }
    }
}
pub fn program_data() -> io::Result<PathBuf> {
    folder(&FOLDERID_ProgramData)
}
pub fn program_files() -> io::Result<PathBuf> {
    folder(&FOLDERID_ProgramFiles)
}

/// 由文字形式的安全描述符得到创建对象时用的安全属性。
struct Access(SECURITY_ATTRIBUTES);
impl Access {
    fn new(sddl: &str) -> io::Result<Access> {
        let mut d: PSECURITY_DESCRIPTOR = null_mut();
        // 安全性：字符串以零结尾；成功时 d 由系统分配，在 Drop 里释放。
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), SDDL_REVISION_1, &mut d, null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Access(SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: d, bInheritHandle: 0 }))
    }
}
impl Drop for Access {
    fn drop(&mut self) {
        // 安全性：由系统分配，只释放一次。
        unsafe { LocalFree(self.0.lpSecurityDescriptor) };
    }
}

/// 建立只有管理员和系统能访问的目录。目录已经存在时核对所有者：
/// 任何用户都能在 ProgramData 下建目录，可能有人抢先建好，放进自己的设置。
pub fn make_dir(path: &Path) -> io::Result<()> {
    let a = Access::new("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    let w = wide(path);
    // 安全性：路径以零结尾，安全属性在调用期间有效。
    if unsafe { CreateDirectoryW(w.as_ptr(), &a.0) } != 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(e);
    }
    let (mut owner, mut d): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
    // 安全性：owner 指向 d 之内，用完再释放 d。
    let trusted = unsafe {
        let r = GetNamedSecurityInfoW(w.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut d);
        let ok = r == 0 && [WinBuiltinAdministratorsSid, WinLocalSystemSid].iter().any(|&k| IsWellKnownSid(owner, k) != 0);
        LocalFree(d);
        ok
    };
    if trusted {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("目录 {} 不是由管理员建立的，请检查后删除，或用 --state 另选一个", path.display())))
    }
}

/// 命名管道的监听端。
pub struct Listener {
    name: Vec<u16>,
    next: File,
}
impl Listener {
    pub fn bind(path: &Path) -> io::Result<Listener> {
        let name = wide(path);
        let next = instance(&name, FILE_FLAG_FIRST_PIPE_INSTANCE)?;
        Ok(Listener { name, next })
    }
    pub fn accept(&mut self) -> io::Result<File> {
        // 安全性：句柄有效；以同步方式打开，不需要 OVERLAPPED。
        let ok = unsafe { ConnectNamedPipe(self.next.as_raw_handle(), null_mut()) } != 0;
        let e = io::Error::last_os_error();
        let conn = std::mem::replace(&mut self.next, instance(&self.name, 0)?);
        // 已经连上：对方在两次调用之间就来了。
        if ok || e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) { Ok(conn) } else { Err(e) }
    }
}
fn instance(name: &[u16], first: u32) -> io::Result<File> {
    let a = Access::new("D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
    let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // 安全性：名称以零结尾，安全属性在调用期间有效；得到的句柄归 File 所有。
    unsafe {
        let h = CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX | first, mode, PIPE_UNLIMITED_INSTANCES, 16 << 10, 16 << 10, 0, &a.0);
        if h == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(File::from_raw_handle(h)) }
    }
}

pub fn connect(path: &Path) -> io::Result<File> {
    let mut tries = 0;
    loop {
        // 只允许对方查看身份，不允许以本用户的身份行事。
        match OpenOptions::new().read(true).write(true).security_qos_flags(SECURITY_IDENTIFICATION).open(path) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 5 => {
                tries += 1;
                // 安全性：名称以零结尾。
                unsafe { WaitNamedPipeW(wide(path).as_ptr(), 1000) };
            }
            r => return r,
        }
    }
}
