// Rust implementations of the shell module. Every item lives in a private
// module so that its imports cannot clash with other files sourced into the
// same crate root; the public API is re-exported below.

pub use morloc_shell_rs::*;

#[allow(non_snake_case, dead_code)]
mod morloc_shell_rs {

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::raw::{c_char, c_double, c_int, c_long, c_void};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

// ============================================================================
// Record types; field and constructor order follow shell/main.loc
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
pub struct FileStat {
    pub size: i64,
    pub mtime: i64,
    pub atime: i64,
    pub ctime: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub owner: String,
    pub group: String,
    pub nlinks: u64,
    pub isFile: bool,
    pub isDir: bool,
    pub isSymlink: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcessResult {
    pub exitCode: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcessInfo {
    pub pid: i32,
    pub ppid: i32,
    pub user: String,
    pub state: String,
    pub cpuPercent: f64,
    pub memPercent: f64,
    pub virt: i64,
    pub rss: i64,
    pub shared: i64,
    pub nice: i64,
    pub priority: i64,
    pub cpuTime: f64,
    pub command: String,
    pub cmdline: String,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct MemInfo {
    pub total: i64,
    pub available: i64,
    pub used: i64,
    pub free: i64,
    pub buffers: i64,
    pub cached: i64,
    pub swapTotal: i64,
    pub swapUsed: i64,
    pub swapFree: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiskInfo {
    pub mountPoint: String,
    pub fsType: String,
    pub total: i64,
    pub used: i64,
    pub free: i64,
    pub usagePercent: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SystemInfo {
    pub osName: String,
    pub nodeName: String,
    pub release: String,
    pub version: String,
    pub machine: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LoadInfo {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    RegularFile = 0,
    Directory = 1,
    Symlink = 2,
    Fifo = 3,
    Socket = 4,
    CharDevice = 5,
    BlockDevice = 6,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FileInfo {
    pub kind: FileKind,
    pub size: i64,
    pub allocated: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlinks: u64,
    pub device: u64,
    pub inode: u64,
    pub mtime: i64,
    pub ctime: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DirEntry {
    pub name: String,
    pub path: String,
    pub isFile: bool,
    pub isDir: bool,
    pub isSymlink: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LsOpts {
    pub showAll: bool,
    pub followSymlinks: bool,
    pub sortByTime: bool,
    pub reverseOrder: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FindOpts {
    pub namePattern: String,
    pub maxDepth: i64,
    pub filesOnly: bool,
    pub dirsOnly: bool,
    pub followSymlinks: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CpOpts {
    pub recursive: bool,
    pub preserve: bool,
    pub noClobber: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RmOpts {
    pub recursive: bool,
    pub force: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RunOpts {
    pub cwd: String,
    pub env: Vec<String>,
    pub timeout: i64,
    pub mergeStderr: bool,
}

// ============================================================================
// libc functions std does not wrap
// ============================================================================

#[cfg(any(target_os = "linux", target_os = "android"))]
const UTS_LEN: usize = 65;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const UTS_LEN: usize = 256;

#[repr(C)]
struct Utsname {
    sysname: [c_char; UTS_LEN],
    nodename: [c_char; UTS_LEN],
    release: [c_char; UTS_LEN],
    version: [c_char; UTS_LEN],
    machine: [c_char; UTS_LEN],
    #[cfg(any(target_os = "linux", target_os = "android"))]
    domainname: [c_char; UTS_LEN],
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const SC_NPROCESSORS_ONLN: c_int = 84;
#[cfg(target_os = "macos")]
const SC_NPROCESSORS_ONLN: c_int = 58;

const ERANGE_LINUX_MACOS: i32 = 34;

// Storage for a struct passwd or struct group: both are smaller than this on
// every supported platform, and both begin with their name pointer.
type NssRecord = [u64; 32];

extern "C" {
    fn uname(buf: *mut Utsname) -> c_int;
    fn gethostname(name: *mut c_char, len: usize) -> c_int;
    fn sysconf(name: c_int) -> c_long;
    fn getloadavg(loadavg: *mut c_double, nelem: c_int) -> c_int;
    fn fnmatch(pattern: *const c_char, string: *const c_char, flags: c_int) -> c_int;
    fn kill(pid: i32, sig: c_int) -> c_int;
    fn waitpid(pid: i32, status: *mut c_int, options: c_int) -> i32;
    fn utimes(path: *const c_char, times: *const c_void) -> c_int;
    fn getpwuid_r(uid: u32, pwd: *mut NssRecord, buf: *mut c_char, buflen: usize, result: *mut *mut NssRecord) -> c_int;
    fn getgrgid_r(gid: u32, grp: *mut NssRecord, buf: *mut c_char, buflen: usize, result: *mut *mut NssRecord) -> c_int;
}

type NssLookup = unsafe extern "C" fn(u32, *mut NssRecord, *mut c_char, usize, *mut *mut NssRecord) -> c_int;

// The name of a user or group id, or the id itself when it has no entry.
fn nss_name(lookup: NssLookup, id: u32) -> String {
    let mut buflen = 1024usize;
    loop {
        let mut rec: NssRecord = [0; 32];
        let mut buf = vec![0 as c_char; buflen];
        let mut result: *mut NssRecord = std::ptr::null_mut();
        let rc = unsafe { lookup(id, &mut rec, buf.as_mut_ptr(), buflen, &mut result) };
        if rc == ERANGE_LINUX_MACOS && buflen < (1 << 20) {
            buflen *= 4;
            continue;
        }
        if rc != 0 || result.is_null() {
            return id.to_string();
        }
        let name = unsafe { *(rec.as_ptr() as *const *const c_char) };
        if name.is_null() {
            return id.to_string();
        }
        return unsafe { CStr::from_ptr(name) }.to_string_lossy().into_owned();
    }
}

fn owner_name(uid: u32) -> String { nss_name(getpwuid_r, uid) }
fn group_name(gid: u32) -> String { nss_name(getgrgid_r, gid) }

fn c_path(what: &str, p: &str) -> CString {
    CString::new(p).unwrap_or_else(|_| panic!("{}: path '{}' holds a NUL byte", what, p))
}

fn last_err() -> std::io::Error { std::io::Error::last_os_error() }

// ============================================================================
// Internal helpers
// ============================================================================

fn errtext(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) if s.ends_with(')') => s[..i].to_string(),
        _ => s,
    }
}

fn fail(what: &str, p: &str, e: &std::io::Error) -> ! {
    panic!("{}: '{}': {}", what, p, errtext(e))
}

fn os_to_string(what: &str, s: &OsStr) -> String {
    match s.to_str() {
        Some(x) => x.to_string(),
        None => panic!("{}: '{}' is not valid UTF-8", what, s.to_string_lossy()),
    }
}

fn utf8(what: &str, p: &str, bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|_| panic!("{}: '{}' is not valid UTF-8", what, p))
}

fn is_not_found(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)
}

fn is_nul_path(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::InvalidInput
}

// Names in a directory, unsorted. Fails, naming the directory, if it cannot
// be read.
fn dir_names(what: &str, d: &str) -> Vec<String> {
    let rd = std::fs::read_dir(if d.is_empty() { "." } else { d }).unwrap_or_else(|e| fail(what, d, &e));
    let mut names = Vec::new();
    for ent in rd {
        let ent = ent.unwrap_or_else(|e| fail(what, d, &e));
        names.push(os_to_string(what, &ent.file_name()));
    }
    names
}

// Names in a directory, or none if it cannot be read.
fn dir_names_quiet(d: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(rd) = std::fs::read_dir(if d.is_empty() { "." } else { d }) {
        for ent in rd.flatten() {
            names.push(os_to_string("listing", &ent.file_name()));
        }
    }
    names
}

fn fn_match(pattern: &str, name: &str) -> bool {
    let (Ok(p), Ok(n)) = (CString::new(pattern), CString::new(name)) else { return false };
    unsafe { fnmatch(p.as_ptr(), n.as_ptr(), 0) == 0 }
}

fn file_id(m: &std::fs::Metadata) -> (u64, u64) { (m.dev(), m.ino()) }

fn lstat_or_throw(p: &str) -> std::fs::Metadata {
    std::fs::symlink_metadata(p).unwrap_or_else(|e| panic!("cannot read the status of '{}': {}", p, errtext(&e)))
}

fn file_kind(p: &str, t: std::fs::FileType) -> FileKind {
    if t.is_file() { FileKind::RegularFile }
    else if t.is_dir() { FileKind::Directory }
    else if t.is_symlink() { FileKind::Symlink }
    else if t.is_fifo() { FileKind::Fifo }
    else if t.is_socket() { FileKind::Socket }
    else if t.is_char_device() { FileKind::CharDevice }
    else if t.is_block_device() { FileKind::BlockDevice }
    else { panic!("'{}' has an unknown file type", p) }
}

fn dir_entry(name: &str, full: String) -> DirEntry {
    let (f, d, l) = match std::fs::symlink_metadata(&full) {
        Ok(m) => (m.file_type().is_file(), m.file_type().is_dir(), m.file_type().is_symlink()),
        Err(_) => (false, false, false),
    };
    DirEntry { name: name.to_string(), path: full, isFile: f, isDir: d, isSymlink: l }
}

// Follows symbolic links; a path that does not exist is Ok(None).
fn status(what: &str, p: &str) -> Option<std::fs::Metadata> {
    match std::fs::metadata(p) {
        Ok(m) => Some(m),
        Err(e) if is_not_found(&e) || is_nul_path(&e) => None,
        Err(e) => fail(what, p, &e),
    }
}

// ============================================================================
// A. Pure path operations (POSIX os.path semantics)
// ============================================================================

fn split_ext(p: &str) -> (&str, &str) {
    let sep = p.rfind('/').map(|i| i + 1).unwrap_or(0);
    if let Some(dot) = p.rfind('.') {
        if dot > sep {
            let mut i = sep;
            while i < dot {
                if p.as_bytes()[i] != b'.' {
                    return (&p[..dot], &p[dot..]);
                }
                i += 1;
            }
        }
    }
    (p, "")
}

pub fn morloc_shell_path_join(a: &str, b: &str) -> String {
    if b.starts_with('/') || a.is_empty() {
        b.to_string()
    } else if a.ends_with('/') {
        format!("{}{}", a, b)
    } else {
        format!("{}/{}", a, b)
    }
}

pub fn morloc_shell_path_split(p: &str) -> (String, String) {
    let i = p.rfind('/').map(|i| i + 1).unwrap_or(0);
    let (head, tail) = (&p[..i], &p[i..]);
    let trimmed = head.trim_end_matches('/');
    let head = if trimmed.is_empty() { head } else { trimmed };
    (head.to_string(), tail.to_string())
}

pub fn morloc_shell_path_dir(p: &str) -> String { morloc_shell_path_split(p).0 }

pub fn morloc_shell_path_base(p: &str) -> String {
    p[p.rfind('/').map(|i| i + 1).unwrap_or(0)..].to_string()
}

pub fn morloc_shell_path_ext(p: &str) -> String { split_ext(p).1.to_string() }

pub fn morloc_shell_path_stem(p: &str) -> String {
    split_ext(&morloc_shell_path_base(p)).0.to_string()
}

pub fn morloc_shell_replace_ext(p: &str, ext: &str) -> String {
    format!("{}{}", split_ext(p).0, ext)
}

pub fn morloc_shell_add_ext(p: &str, ext: &str) -> String { format!("{}{}", p, ext) }

pub fn morloc_shell_drop_ext(p: &str) -> String { split_ext(p).0.to_string() }

pub fn morloc_shell_norm_path(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let initial = if p.starts_with("//") && !p.starts_with("///") { 2 }
                  else if p.starts_with('/') { 1 } else { 0 };
    let mut comps: Vec<&str> = Vec::new();
    for c in p.split('/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c != ".." || (initial == 0 && comps.is_empty()) || comps.last() == Some(&"..") {
            comps.push(c);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let out = format!("{}{}", "/".repeat(initial), comps.join("/"));
    if out.is_empty() { ".".to_string() } else { out }
}

pub fn morloc_shell_is_absolute(p: &str) -> bool { p.starts_with('/') }

pub fn morloc_shell_is_relative(p: &str) -> bool { !p.starts_with('/') }

pub fn morloc_shell_path_components(p: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut p = p.to_string();
    loop {
        let (head, tail) = morloc_shell_path_split(&p);
        if !tail.is_empty() {
            parts.push(tail);
            p = head;
        } else if !head.is_empty() && head != p {
            p = head;
        } else {
            if !head.is_empty() {
                parts.push(head);
            }
            break;
        }
    }
    parts.reverse();
    parts
}

// ============================================================================
// B. Filesystem navigation
// ============================================================================

pub fn morloc_shell_pwd() -> String {
    let d = std::env::current_dir().unwrap_or_else(|e| panic!("pwd: {}", errtext(&e)));
    os_to_string("pwd", d.as_os_str())
}

pub fn morloc_shell_cd(d: &str) {
    std::env::set_current_dir(d).unwrap_or_else(|e| fail("cd", d, &e));
}

pub fn morloc_shell_realpath(p: &str) -> String {
    let r = std::fs::canonicalize(p).unwrap_or_else(|e| fail("realpath", p, &e));
    os_to_string("realpath", r.as_os_str())
}

#[allow(deprecated)]
pub fn morloc_shell_home_dir() -> String {
    if let Some(h) = std::env::var_os("HOME") {
        return os_to_string("homeDir", &h);
    }
    match std::env::home_dir() {
        Some(h) => os_to_string("homeDir", h.as_os_str()),
        None => ".".to_string(),
    }
}

pub fn morloc_shell_tmp_dir() -> String {
    let mut dir: Option<OsString> = None;
    for var in ["TMPDIR", "TMP", "TEMP", "TEMPDIR"] {
        if let Some(v) = std::env::var_os(var) {
            if !v.is_empty() {
                dir = Some(v);
                break;
            }
        }
    }
    let dir = os_to_string("tmpDir", &dir.unwrap_or_else(|| OsString::from("/tmp")));
    match std::fs::metadata(&dir) {
        Ok(m) if m.is_dir() => dir,
        Ok(_) => panic!("tmpDir: '{}' is not a directory", dir),
        Err(e) => fail("tmpDir", &dir, &e),
    }
}

// ============================================================================
// C. Directory listing
// ============================================================================

pub fn morloc_shell_ls(d: &str) -> Vec<String> {
    let mut names = dir_names("ls", d);
    names.sort();
    names
}

pub fn morloc_shell_ls_with(opts: &LsOpts, d: &str) -> Vec<String> {
    let mut names: Vec<String> = dir_names("lsWith", d)
        .into_iter()
        .filter(|n| opts.showAll || !n.starts_with('.'))
        .collect();
    names.sort();
    if opts.sortByTime {
        let mut timed: Vec<((i64, i64), String)> = names
            .into_iter()
            .map(|n| {
                let full = morloc_shell_path_join(d, &n);
                let m = std::fs::metadata(&full).unwrap_or_else(|e| fail("lsWith", &full, &e));
                ((m.mtime(), m.mtime_nsec()), n)
            })
            .collect();
        timed.sort_by(|a, b| b.0.cmp(&a.0));
        names = timed.into_iter().map(|(_, n)| n).collect();
    }
    if opts.reverseOrder {
        names.reverse();
    }
    names
}

pub fn morloc_shell_ls_stat(d: &str) -> Vec<DirEntry> {
    let mut names = dir_names("lsStat", d);
    names.sort();
    names.iter().map(|n| dir_entry(n, morloc_shell_path_join(d, n))).collect()
}

// ============================================================================
// D. File management
// ============================================================================

fn set_times(what: &str, dst: &str, m: &std::fs::Metadata) {
    let to_time = |s: i64, ns: i64| {
        let base = std::time::UNIX_EPOCH;
        if s >= 0 {
            base + Duration::new(s as u64, ns as u32)
        } else {
            base - Duration::from_secs((-s) as u64) + Duration::from_nanos(ns as u64)
        }
    };
    let times = std::fs::FileTimes::new()
        .set_accessed(to_time(m.atime(), m.atime_nsec()))
        .set_modified(to_time(m.mtime(), m.mtime_nsec()));
    let f = std::fs::File::open(dst).unwrap_or_else(|e| fail(what, dst, &e));
    f.set_times(times).unwrap_or_else(|e| fail(what, dst, &e));
}

// Mode, then ownership where the user may set it (as cp -p), then times.
fn preserve_attrs(what: &str, dst: &str, m: &std::fs::Metadata) {
    std::fs::set_permissions(dst, std::fs::Permissions::from_mode(m.mode() & 0o7777))
        .unwrap_or_else(|e| fail(what, dst, &e));
    if let Err(e) = std::os::unix::fs::chown(dst, Some(m.uid()), Some(m.gid())) {
        if e.kind() != std::io::ErrorKind::PermissionDenied {
            fail(what, dst, &e);
        }
    }
    set_times(what, dst, m);
}

fn copy_regular(what: &str, src: &str, m: &std::fs::Metadata, dst: &str, preserve: bool) {
    if !m.file_type().is_file() {
        panic!("{}: '{}' is not a regular file or directory", what, src);
    }
    std::fs::copy(src, dst).unwrap_or_else(|e| fail(what, src, &e));
    if preserve {
        preserve_attrs(what, dst, m);
    }
}

// Refuses, before anything is written, a `dst` that lies inside `src`.
fn refuse_dst_inside(what: &str, src: &str, dst: &str) {
    let src_id = file_id(&std::fs::metadata(src).unwrap_or_else(|e| fail(what, src, &e)));
    let mut probe = std::path::PathBuf::from(if dst.is_empty() { "." } else { dst });
    let canon = loop {
        if let Ok(c) = std::fs::canonicalize(&probe) {
            break c;
        }
        if !probe.pop() || probe.as_os_str().is_empty() {
            break std::fs::canonicalize(".").unwrap_or_else(|e| fail(what, dst, &e));
        }
    };
    for a in canon.ancestors() {
        if let Ok(m) = std::fs::metadata(a) {
            if file_id(&m) == src_id {
                panic!("{}: cannot copy '{}' into itself ('{}')", what, src, dst);
            }
        }
    }
}

// Copies the tree at `src` onto `dst`, merging into `dst` if it exists. With
// `links`, symbolic links are copied as links; otherwise they are followed.
fn copy_tree(what: &str, src: &str, dst: &str, links: bool, preserve: bool,
             dst_root: &mut Option<(u64, u64)>, chain: &mut Vec<(u64, u64)>) {
    let m = std::fs::metadata(src).unwrap_or_else(|e| fail(what, src, &e));
    let id = file_id(&m);
    if *dst_root == Some(id) {
        panic!("{}: cannot copy '{}' into itself", what, src);
    }
    if chain.contains(&id) {
        panic!("{}: '{}' is a symbolic link cycle", what, src);
    }
    std::fs::create_dir_all(dst).unwrap_or_else(|e| fail(what, dst, &e));
    if dst_root.is_none() {
        let dm = std::fs::metadata(dst).unwrap_or_else(|e| fail(what, dst, &e));
        if file_id(&dm) == id {
            panic!("{}: '{}' and '{}' are the same directory", what, src, dst);
        }
        *dst_root = Some(file_id(&dm));
    }
    chain.push(id);
    let mut names = dir_names(what, src);
    names.sort();
    for n in names {
        let s = morloc_shell_path_join(src, &n);
        let d = morloc_shell_path_join(dst, &n);
        let lm = std::fs::symlink_metadata(&s).unwrap_or_else(|e| fail(what, &s, &e));
        if links && lm.file_type().is_symlink() {
            let target = std::fs::read_link(&s).unwrap_or_else(|e| fail(what, &s, &e));
            std::os::unix::fs::symlink(&target, &d).unwrap_or_else(|e| fail(what, &d, &e));
            continue;
        }
        let fm = if lm.file_type().is_symlink() {
            std::fs::metadata(&s).unwrap_or_else(|e| fail(what, &s, &e))
        } else {
            lm
        };
        if fm.is_dir() {
            copy_tree(what, &s, &d, links, preserve, dst_root, chain);
        } else {
            copy_regular(what, &s, &fm, &d, preserve);
        }
    }
    chain.pop();
    if preserve {
        preserve_attrs(what, dst, &m);
    }
}

pub fn morloc_shell_cp(opts: &CpOpts, src: &str, dst: &str) {
    if opts.noClobber && status("cp", dst).is_some() {
        return;
    }
    let m = std::fs::metadata(src).unwrap_or_else(|e| fail("cp", src, &e));
    if m.is_dir() {
        if !opts.recursive {
            panic!("cp: '{}' is a directory, which is copied only recursively", src);
        }
        refuse_dst_inside("cp", src, dst);
        copy_tree("cp", src, dst, false, opts.preserve, &mut None, &mut Vec::new());
    } else {
        let target = match status("cp", dst) {
            Some(d) if d.is_dir() => morloc_shell_path_join(dst, &morloc_shell_path_base(src)),
            _ => dst.to_string(),
        };
        copy_regular("cp", src, &m, &target, opts.preserve);
    }
}

pub fn morloc_shell_mv(src: &str, dst: &str) {
    let mut real_dst = dst.to_string();
    if let Some(d) = status("mv", dst) {
        if d.is_dir() {
            let same = std::fs::metadata(src).map(|s| file_id(&s) == file_id(&d)).unwrap_or(false);
            let src_is_link = std::fs::symlink_metadata(src).map(|s| s.file_type().is_symlink()).unwrap_or(false);
            if same && !src_is_link {
                std::fs::rename(src, dst).unwrap_or_else(|e| fail("mv", src, &e));
                return;
            }
            real_dst = morloc_shell_path_join(dst, &morloc_shell_path_base(src.trim_end_matches('/')));
            if std::fs::symlink_metadata(&real_dst).is_ok() {
                panic!("mv: destination path '{}' already exists", real_dst);
            }
        }
    }
    match std::fs::rename(src, &real_dst) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            let lm = std::fs::symlink_metadata(src).unwrap_or_else(|e| fail("mv", src, &e));
            if lm.file_type().is_symlink() {
                let target = std::fs::read_link(src).unwrap_or_else(|e| fail("mv", src, &e));
                std::os::unix::fs::symlink(&target, &real_dst).unwrap_or_else(|e| fail("mv", &real_dst, &e));
                std::fs::remove_file(src).unwrap_or_else(|e| fail("mv", src, &e));
            } else if lm.is_dir() {
                refuse_dst_inside("mv", src, &real_dst);
                copy_tree("mv", src, &real_dst, true, true, &mut None, &mut Vec::new());
                std::fs::remove_dir_all(src).unwrap_or_else(|e| fail("mv", src, &e));
            } else {
                copy_regular("mv", src, &lm, &real_dst, true);
                std::fs::remove_file(src).unwrap_or_else(|e| fail("mv", src, &e));
            }
        }
        Err(e) => fail("mv", src, &e),
    }
}

pub fn morloc_shell_rm(opts: &RmOpts, p: &str) {
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if is_not_found(&e) && opts.force => return,
        Err(e) => fail("rm", p, &e),
    };
    let r = if m.is_dir() {
        if opts.recursive { std::fs::remove_dir_all(p) } else { std::fs::remove_dir(p) }
    } else {
        std::fs::remove_file(p)
    };
    match r {
        Ok(()) => {}
        Err(e) if is_not_found(&e) && opts.force => {}
        Err(e) => fail("rm", p, &e),
    }
}

pub fn morloc_shell_mkdir(d: &str) {
    std::fs::create_dir_all(d).unwrap_or_else(|e| fail("mkdir", d, &e));
}

pub fn morloc_shell_touch(p: &str) {
    if status("touch", p).is_some() {
        let c = c_path("touch", p);
        if unsafe { utimes(c.as_ptr(), std::ptr::null()) } != 0 {
            fail("touch", p, &last_err());
        }
    } else {
        std::fs::OpenOptions::new().append(true).create(true).open(p).unwrap_or_else(|e| fail("touch", p, &e));
    }
}

pub fn morloc_shell_chmod(mode: u32, p: &str) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap_or_else(|e| fail("chmod", p, &e));
}

pub fn morloc_shell_chown(uid: u32, gid: u32, p: &str) {
    std::os::unix::fs::chown(p, Some(uid), Some(gid)).unwrap_or_else(|e| fail("chown", p, &e));
}

pub fn morloc_shell_symlink(target: &str, link: &str) {
    std::os::unix::fs::symlink(target, link).unwrap_or_else(|e| fail("symlink", link, &e));
}

pub fn morloc_shell_hardlink(target: &str, link: &str) {
    std::fs::hard_link(target, link).unwrap_or_else(|e| fail("hardlink", link, &e));
}

pub fn morloc_shell_readlink(p: &str) -> String {
    let t = std::fs::read_link(p).unwrap_or_else(|e| fail("readlink", p, &e));
    os_to_string("readlink", t.as_os_str())
}

pub fn morloc_shell_rename(src: &str, dst: &str) {
    std::fs::rename(src, dst).unwrap_or_else(|e| fail("rename", src, &e));
}

// ============================================================================
// E. File I/O
// ============================================================================

fn lines_of(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text.split('\n').map(|s| s.to_string()).collect();
    if lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    lines
}

pub fn morloc_shell_read_file(p: &str) -> String {
    let bytes = std::fs::read(p).unwrap_or_else(|e| fail("readFile", p, &e));
    utf8("readFile", p, bytes)
}

pub fn morloc_shell_write_file(p: &str, content: &str) {
    std::fs::write(p, content).unwrap_or_else(|e| fail("writeFile", p, &e));
}

pub fn morloc_shell_append_file(p: &str, content: &str) {
    let mut f = std::fs::OpenOptions::new().append(true).create(true).open(p)
        .unwrap_or_else(|e| fail("appendFile", p, &e));
    f.write_all(content.as_bytes()).unwrap_or_else(|e| fail("appendFile", p, &e));
}

pub fn morloc_shell_read_lines(p: &str) -> Vec<String> {
    lines_of(&morloc_shell_read_file(p))
}

pub fn morloc_shell_write_lines(p: &str, lines: &[String]) {
    let mut out = String::new();
    for l in lines {
        out.push_str(l);
        out.push('\n');
    }
    std::fs::write(p, out).unwrap_or_else(|e| fail("writeLines", p, &e));
}

pub fn morloc_shell_read_bytes(p: &str) -> Vec<i64> {
    let bytes = std::fs::read(p).unwrap_or_else(|e| fail("readBytes", p, &e));
    bytes.into_iter().map(|b| b as i64).collect()
}

pub fn morloc_shell_write_bytes(p: &str, data: &[i64]) {
    let mut bytes = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        if !(0..=255).contains(&b) {
            panic!("writeBytes: value {} at index {} is not a byte (0-255)", b, i);
        }
        bytes.push(b as u8);
    }
    std::fs::write(p, bytes).unwrap_or_else(|e| fail("writeBytes", p, &e));
}

pub fn morloc_shell_read_head(p: &str, n: i64) -> Vec<String> {
    let f = std::fs::File::open(p).unwrap_or_else(|e| fail("readHead", p, &e));
    let mut r = BufReader::new(f);
    let mut lines = Vec::new();
    while (lines.len() as i64) < n {
        let mut buf = Vec::new();
        let got = r.read_until(b'\n', &mut buf).unwrap_or_else(|e| fail("readHead", p, &e));
        if got == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        lines.push(utf8("readHead", p, buf));
    }
    lines
}

// ============================================================================
// F. File information
// ============================================================================

pub fn morloc_shell_stat(p: &str) -> FileStat {
    let m = lstat_or_throw(p);
    let t = m.file_type();
    FileStat {
        size: m.size() as i64,
        mtime: m.mtime(),
        atime: m.atime(),
        ctime: m.ctime(),
        mode: m.mode() & 0o7777,
        uid: m.uid(),
        gid: m.gid(),
        owner: owner_name(m.uid()),
        group: group_name(m.gid()),
        nlinks: m.nlink(),
        isFile: t.is_file(),
        isDir: t.is_dir(),
        isSymlink: t.is_symlink(),
    }
}

pub fn morloc_shell_lstat_info(p: &str) -> FileInfo {
    let m = lstat_or_throw(p);
    FileInfo {
        kind: file_kind(p, m.file_type()),
        size: m.size() as i64,
        allocated: (m.blocks() as i64) * 512,
        mode: m.mode() & 0o7777,
        uid: m.uid(),
        gid: m.gid(),
        nlinks: m.nlink(),
        device: m.dev(),
        inode: m.ino(),
        mtime: m.mtime() * 1_000_000 + m.mtime_nsec() / 1000,
        ctime: m.ctime() * 1_000_000 + m.ctime_nsec() / 1000,
    }
}

pub fn morloc_shell_file_size(p: &str) -> i64 {
    let m = std::fs::metadata(p).unwrap_or_else(|e| fail("fileSize", p, &e));
    if !m.is_file() {
        panic!("fileSize: '{}' is not a regular file", p);
    }
    m.len() as i64
}

pub fn morloc_shell_path_exists(p: &str) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(_) => true,
        Err(e) if is_not_found(&e) || is_nul_path(&e) => false,
        Err(e) => fail("pathExists", p, &e),
    }
}

pub fn morloc_shell_is_file(p: &str) -> bool {
    status("isFile", p).map(|m| m.is_file()).unwrap_or(false)
}

pub fn morloc_shell_is_dir(p: &str) -> bool {
    status("isDir", p).map(|m| m.is_dir()).unwrap_or(false)
}

// ============================================================================
// G. Directory traversal
// ============================================================================

fn has_magic(s: &str) -> bool { s.contains(['*', '?', '[']) }

fn lexists(p: &str) -> bool { std::fs::symlink_metadata(p).is_ok() }

fn isdir_quiet(p: &str) -> bool { std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false) }

fn listdir_glob(d: &str, dironly: bool) -> Vec<String> {
    let dd = if d.is_empty() { "." } else { d };
    dir_names_quiet(dd)
        .into_iter()
        .filter(|n| !dironly || isdir_quiet(&morloc_shell_path_join(dd, n)))
        .collect()
}

fn glob1(d: &str, pattern: &str, dironly: bool) -> Vec<String> {
    listdir_glob(d, dironly)
        .into_iter()
        .filter(|n| pattern.starts_with('.') || !n.starts_with('.'))
        .filter(|n| fn_match(pattern, n))
        .collect()
}

fn glob0(d: &str, base: &str) -> Vec<String> {
    if base.is_empty() {
        if isdir_quiet(if d.is_empty() { "." } else { d }) { vec![String::new()] } else { vec![] }
    } else if lexists(&morloc_shell_path_join(d, base)) {
        vec![base.to_string()]
    } else {
        vec![]
    }
}

fn rlistdir(d: &str, dironly: bool, chain: &mut Vec<(u64, u64)>, out: &mut Vec<String>, prefix: &str) {
    let id = std::fs::metadata(if d.is_empty() { "." } else { d }).map(|m| file_id(&m)).ok();
    if let Some(id) = id {
        if chain.contains(&id) {
            return;
        }
        chain.push(id);
    }
    for x in listdir_glob(d, dironly) {
        if x.starts_with('.') {
            continue;
        }
        let rel = if prefix.is_empty() { x.clone() } else { morloc_shell_path_join(prefix, &x) };
        out.push(rel.clone());
        let path = if d.is_empty() { x.clone() } else { morloc_shell_path_join(d, &x) };
        if isdir_quiet(&path) {
            rlistdir(&path, dironly, chain, out, &rel);
        }
    }
    if id.is_some() {
        chain.pop();
    }
}

fn glob2(d: &str, dironly: bool) -> Vec<String> {
    let mut out = Vec::new();
    if d.is_empty() || isdir_quiet(d) {
        out.push(String::new());
    }
    rlistdir(d, dironly, &mut Vec::new(), &mut out, "");
    out
}

fn iglob(pathname: &str, dironly: bool) -> Vec<String> {
    let (dirname, basename) = morloc_shell_path_split(pathname);
    if !has_magic(pathname) {
        let hit = if !basename.is_empty() { lexists(pathname) } else { isdir_quiet(&dirname) };
        return if hit { vec![pathname.to_string()] } else { vec![] };
    }
    if dirname.is_empty() {
        return if basename == "**" { glob2("", dironly) } else { glob1("", &basename, dironly) };
    }
    let dirs = if dirname != pathname && has_magic(&dirname) {
        iglob(&dirname, true)
    } else {
        vec![dirname.clone()]
    };
    let mut out = Vec::new();
    for d in dirs {
        let names = if !has_magic(&basename) {
            glob0(&d, &basename)
        } else if basename == "**" {
            glob2(&d, dironly)
        } else {
            glob1(&d, &basename, dironly)
        };
        for n in names {
            out.push(morloc_shell_path_join(&d, &n));
        }
    }
    out
}

pub fn morloc_shell_glob(pattern: &str) -> Vec<String> {
    let mut r = iglob(pattern, false);
    if pattern.starts_with("**") && r.first().map(|x| x.is_empty()).unwrap_or(false) {
        r.remove(0);
    }
    r.sort();
    r
}

fn find_recursive(dir: &str, opts: &FindOpts, depth: i64, chain: &mut Vec<(u64, u64)>, out: &mut Vec<String>) {
    if opts.maxDepth >= 0 && depth > opts.maxDepth {
        return;
    }
    if let Ok(m) = std::fs::metadata(dir) {
        if chain.contains(&file_id(&m)) {
            return;
        }
        chain.push(file_id(&m));
    } else {
        return;
    }
    let mut subdirs = Vec::new();
    for name in dir_names_quiet(dir) {
        let full = morloc_shell_path_join(dir, &name);
        let m = if opts.followSymlinks {
            std::fs::metadata(&full).or_else(|_| std::fs::symlink_metadata(&full))
        } else {
            std::fs::symlink_metadata(&full)
        };
        let Ok(m) = m else { continue };
        let (is_dir, is_file) = (m.is_dir(), m.is_file());
        if fn_match(&opts.namePattern, &name) {
            let keep = if is_dir { !opts.filesOnly }
                       else if is_file { !opts.dirsOnly }
                       else { !opts.filesOnly && !opts.dirsOnly };
            if keep {
                out.push(full.clone());
            }
        }
        if is_dir {
            subdirs.push(full);
        }
    }
    for sd in subdirs {
        find_recursive(&sd, opts, depth + 1, chain, out);
    }
    chain.pop();
}

pub fn morloc_shell_find(opts: &FindOpts, d: &str) -> Vec<String> {
    let mut out = Vec::new();
    find_recursive(d, opts, 0, &mut Vec::new(), &mut out);
    out.sort();
    out
}

type WalkStep = (String, Vec<String>, Vec<String>);

fn walk_dfs<F: Fn(&DirEntry) -> bool>(dir: &str, pred: &F, out: &mut Vec<WalkStep>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut names: Vec<String> = rd.flatten().map(|e| os_to_string("walk", &e.file_name())).collect();
    names.sort();
    let (mut subdirs, mut files) = (Vec::new(), Vec::new());
    for name in names {
        let de = dir_entry(&name, morloc_shell_path_join(dir, &name));
        if pred(&de) {
            if de.isDir { subdirs.push(name) } else { files.push(name) }
        }
    }
    out.push((dir.to_string(), subdirs.clone(), files));
    for sd in subdirs {
        walk_dfs(&morloc_shell_path_join(dir, &sd), pred, out);
    }
}

pub fn morloc_shell_walk(d: &str) -> Vec<(String, Vec<String>, Vec<String>)> {
    let mut out = Vec::new();
    walk_dfs(d, &|_: &DirEntry| true, &mut out);
    out
}

pub fn morloc_shell_walk_filter<F: Fn(&DirEntry) -> bool>(pred: F, d: &str) -> Vec<(String, Vec<String>, Vec<String>)> {
    let mut out = Vec::new();
    walk_dfs(d, &pred, &mut out);
    out
}

// ============================================================================
// H. Process execution
// ============================================================================

fn spawn_reader<R: Read + Send + 'static>(mut r: R, k: usize, tx: mpsc::Sender<(usize, Vec<u8>)>) {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = r.read_to_end(&mut buf);
        let _ = tx.send((k, buf));
    });
}

// Runs argv[0] with the remaining arguments, collecting its output. A
// program that cannot be found or executed reports exit code 127. A run
// still going after `timeout_s` seconds (0: no limit) is killed and reported
// as exit code -1 with stderr "timeout". A child killed by signal N
// reports -N.
fn run_command(argv: &[String], cwd: &str, env_pairs: &[String], merge: bool, timeout_s: i64) -> ProcessResult {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    if !cwd.is_empty() && cwd != "." {
        cmd.current_dir(cwd);
    }
    for pair in env_pairs {
        match pair.split_once('=') {
            Some((k, v)) => { cmd.env(k, v); }
            None => panic!("run: environment entry '{}' is not of the form KEY=VALUE", pair),
        }
    }
    let (tx, rx) = mpsc::channel();
    let readers;
    let mut child;
    if merge {
        let (r, w) = std::io::pipe().unwrap_or_else(|e| panic!("run: pipe: {}", errtext(&e)));
        let w2 = w.try_clone().unwrap_or_else(|e| panic!("run: pipe: {}", errtext(&e)));
        cmd.stdout(w).stderr(w2);
        child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return spawn_failure(&e),
        };
        drop(cmd);
        spawn_reader(r, 0, tx);
        readers = 1;
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return spawn_failure(&e),
        };
        spawn_reader(child.stdout.take().unwrap(), 0, tx.clone());
        spawn_reader(child.stderr.take().unwrap(), 1, tx);
        readers = 2;
    }
    let deadline = if timeout_s > 0 { Some(Instant::now() + Duration::from_secs(timeout_s as u64)) } else { None };
    let mut outs: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut timed_out = false;
    for _ in 0..readers {
        let got = match deadline {
            None => rx.recv().ok(),
            Some(dl) => match rx.recv_timeout(dl.saturating_duration_since(Instant::now())) {
                Ok(x) => Some(x),
                Err(mpsc::RecvTimeoutError::Timeout) => { timed_out = true; break; }
                Err(mpsc::RecvTimeoutError::Disconnected) => None,
            },
        };
        if let Some((k, bytes)) = got {
            outs[k] = bytes;
        }
    }
    let status = loop {
        if timed_out {
            let _ = child.kill();
            let _ = child.wait();
            return ProcessResult { exitCode: -1, stdout: String::new(), stderr: "timeout".to_string() };
        }
        match deadline {
            None => break child.wait().unwrap_or_else(|e| panic!("run: wait: {}", errtext(&e))),
            Some(dl) => match child.try_wait().unwrap_or_else(|e| panic!("run: wait: {}", errtext(&e))) {
                Some(s) => break s,
                None => {
                    let left = dl.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        timed_out = true;
                    } else {
                        std::thread::sleep(left.min(Duration::from_millis(10)));
                    }
                }
            },
        }
    };
    let code = status.code().or_else(|| status.signal().map(|s| -s)).unwrap_or(-1);
    let [o, e] = outs;
    ProcessResult {
        exitCode: code,
        stdout: utf8("run: output of", &argv[0], o),
        stderr: utf8("run: error output of", &argv[0], e),
    }
}

fn spawn_failure(e: &std::io::Error) -> ProcessResult {
    match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied =>
            ProcessResult { exitCode: 127, stdout: String::new(), stderr: String::new() },
        _ => ProcessResult { exitCode: -1, stdout: String::new(), stderr: format!("spawn: {}", errtext(e)) },
    }
}

fn argv_of(cmd: &str, args: &[String]) -> Vec<String> {
    let mut argv = vec![cmd.to_string()];
    argv.extend(args.iter().cloned());
    argv
}

pub fn morloc_shell_run(cmd: &str, args: &[String]) -> ProcessResult {
    run_command(&argv_of(cmd, args), ".", &[], false, 0)
}

pub fn morloc_shell_run_with(opts: &RunOpts, cmd: &str, args: &[String]) -> ProcessResult {
    run_command(&argv_of(cmd, args), &opts.cwd, &opts.env, opts.mergeStderr, opts.timeout)
}

pub fn morloc_shell_shell(cmd: &str) -> ProcessResult {
    run_command(&["/bin/sh".to_string(), "-c".to_string(), cmd.to_string()], ".", &[], false, 0)
}

pub fn morloc_shell_capture(cmd: &str, args: &[String]) -> String {
    morloc_shell_run(cmd, args).stdout
}

fn capture_argv(argv: &[&str]) -> String {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    run_command(&argv, ".", &[], false, 0).stdout
}

// ============================================================================
// I. Process information
// ============================================================================

pub fn morloc_shell_get_pid() -> i32 { std::process::id() as i32 }

pub fn morloc_shell_get_parent_pid() -> i32 { std::os::unix::process::parent_id() as i32 }

// Process listings come from ps(1), whose POSIX fields read the same on Linux
// and macOS. Two calls: the command name is the last field of one, the full
// command line of the other, since either may contain spaces.
const PS_FIELDS: [&str; 11] = ["pid", "ppid", "uid", "pcpu", "pmem", "vsz", "rss", "nice", "pri", "time", "stat"];

fn split_ws(line: &str, max_fields: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() {
        if out.len() + 1 == max_fields {
            out.push(rest.trim_end().to_string());
            break;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        out.push(rest[..end].to_string());
        rest = rest[end..].trim_start();
    }
    out
}

fn parse_num<T: std::str::FromStr>(what: &str, s: &str) -> T {
    s.trim().parse().unwrap_or_else(|_| panic!("cannot read {} from '{}'", what, s))
}

// Seconds in a ps TIME field: [[DD-]HH:]MM:SS[.ss].
fn ps_seconds(text: &str) -> f64 {
    let (days, rest) = match text.split_once('-') {
        Some((d, r)) => (parse_num::<f64>("a ps time", d), r),
        None => (0.0, text),
    };
    let mut secs = 0.0;
    for part in rest.split(':') {
        secs = secs * 60.0 + parse_num::<f64>("a ps time", part);
    }
    days * 86400.0 + secs
}

// "-" is the nice value of a real-time process.
fn ps_int(text: &str) -> i64 { text.parse().unwrap_or(0) }

fn shared_bytes(pid: i32) -> i64 {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{}/status", pid)) else { return 0 };
    let mut total = 0i64;
    for line in text.lines() {
        if line.starts_with("RssFile:") || line.starts_with("RssShmem:") {
            let v = line.split_whitespace().nth(1).unwrap_or("0");
            total += parse_num::<i64>("a memory size", v) * 1024;
        }
    }
    total
}

fn processes(pids: &[i32]) -> Vec<ProcessInfo> {
    let mut base: Vec<String> = vec!["ps".to_string()];
    if pids.is_empty() {
        base.push("-A".to_string());
    } else {
        base.push("-p".to_string());
        base.push(pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","));
    }
    let cols = PS_FIELDS.iter().map(|f| format!("{}=", f)).collect::<Vec<_>>().join(",") + ",comm=";
    let mut args_argv = base.clone();
    args_argv.extend(["-o".to_string(), "pid=,args=".to_string()]);
    let mut argv = base;
    argv.extend(["-o".to_string(), cols]);

    let mut args_by_pid: HashMap<i32, String> = HashMap::new();
    for line in lines_of(&run_command(&args_argv, ".", &[], false, 0).stdout) {
        let parts = split_ws(&line, 2);
        if !parts.is_empty() {
            let pid: i32 = parse_num("a pid", &parts[0]);
            args_by_pid.insert(pid, parts.get(1).cloned().unwrap_or_default());
        }
    }
    let mut result = Vec::new();
    for line in lines_of(&run_command(&argv, ".", &[], false, 0).stdout) {
        let parts = split_ws(&line, PS_FIELDS.len() + 1);
        if parts.len() <= PS_FIELDS.len() {
            continue;
        }
        let pid: i32 = parse_num("a pid", &parts[0]);
        result.push(ProcessInfo {
            pid,
            ppid: parse_num("a pid", &parts[1]),
            user: owner_name(parse_num("a uid", &parts[2])),
            state: parts[10].clone(),
            cpuPercent: parse_num("a cpu percentage", &parts[3]),
            memPercent: parse_num("a memory percentage", &parts[4]),
            virt: parse_num::<i64>("a memory size", &parts[5]) * 1024,
            rss: parse_num::<i64>("a memory size", &parts[6]) * 1024,
            shared: shared_bytes(pid),
            nice: ps_int(&parts[7]),
            priority: ps_int(&parts[8]),
            cpuTime: ps_seconds(&parts[9]),
            command: morloc_shell_path_base(&parts[11]),
            cmdline: args_by_pid.get(&pid).cloned().unwrap_or_default(),
        });
    }
    result
}

pub fn morloc_shell_list_processes() -> Vec<ProcessInfo> { processes(&[]) }

pub fn morloc_shell_get_process(pid: i32) -> ProcessInfo {
    processes(&[pid]).into_iter().next().unwrap_or_else(|| panic!("Process {} not found", pid))
}

pub fn morloc_shell_process_children(pid: i32) -> Vec<ProcessInfo> {
    processes(&[]).into_iter().filter(|p| p.ppid == pid).collect()
}

pub fn morloc_shell_kill(sig: i32, pid: i32) {
    if unsafe { kill(pid, sig) } != 0 {
        panic!("kill: cannot send signal {} to process {}: {}", sig, pid, errtext(&last_err()));
    }
}

pub fn morloc_shell_wait_pid(pid: i32) -> i32 {
    let mut status: c_int = 0;
    loop {
        if unsafe { waitpid(pid, &mut status, 0) } >= 0 {
            break;
        }
        let e = last_err();
        if e.kind() != std::io::ErrorKind::Interrupted {
            panic!("waitPid: cannot wait for process {}: {}", pid, errtext(&e));
        }
    }
    std::process::ExitStatus::from_raw(status).code().unwrap_or(-1)
}

// ============================================================================
// J. System information
// ============================================================================

fn c_field(f: &[c_char]) -> String {
    let bytes: Vec<u8> = f.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn morloc_shell_uname() -> SystemInfo {
    let mut u: Utsname = unsafe { std::mem::zeroed() };
    if unsafe { uname(&mut u) } != 0 {
        panic!("uname: {}", errtext(&last_err()));
    }
    SystemInfo {
        osName: c_field(&u.sysname),
        nodeName: c_field(&u.nodename),
        release: c_field(&u.release),
        version: c_field(&u.version),
        machine: c_field(&u.machine),
    }
}

pub fn morloc_shell_hostname() -> String {
    let mut buf = [0 as c_char; 256];
    if unsafe { gethostname(buf.as_mut_ptr(), buf.len() - 1) } != 0 {
        panic!("hostname: {}", errtext(&last_err()));
    }
    c_field(&buf)
}

// Seconds since the epoch from `sysctl -n kern.boottime`:
// "{ sec = 1700000000, usec = 250000 } Tue Nov 14 ...".
fn parse_boottime(text: &str) -> f64 {
    let num_after = |key: &str| -> Option<f64> {
        let i = text.find(key)? + key.len();
        let digits: String = text[i..].chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    };
    match (num_after("sec = "), num_after("usec = ")) {
        (Some(s), Some(u)) => s + u / 1e6,
        _ => panic!("cannot read the boot time: {}", text.trim()),
    }
}

pub fn morloc_shell_uptime() -> f64 {
    if cfg!(target_os = "macos") {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64()).unwrap_or(0.0);
        return now - parse_boottime(&capture_argv(&["sysctl", "-n", "kern.boottime"]));
    }
    let text = std::fs::read_to_string("/proc/uptime").unwrap_or_else(|e| fail("uptime", "/proc/uptime", &e));
    match text.split_whitespace().next().and_then(|s| s.parse().ok()) {
        Some(x) => x,
        None => panic!("cannot read /proc/uptime"),
    }
}

pub fn morloc_shell_cpu_count() -> i64 {
    let n = unsafe { sysconf(SC_NPROCESSORS_ONLN) };
    if n < 1 {
        panic!("cpuCount: {}", errtext(&last_err()));
    }
    n as i64
}

// MemInfo from macOS's hw.memsize, `vm_stat` and vm.swapusage.
fn parse_darwin_mem(total: i64, vm_stat: &str, swapusage: &str) -> MemInfo {
    let mut page = 4096i64;
    if let Some(i) = vm_stat.find("page size of ") {
        let digits: String = vm_stat[i + 13..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(p) = digits.parse() { page = p; }
    }
    let mut pages: HashMap<String, i64> = HashMap::new();
    for line in vm_stat.lines() {
        let Some((key, val)) = line.split_once(':') else { continue };
        let val: String = val.chars().filter(|&c| c != ' ' && c != '.').collect();
        if !val.is_empty() && val.chars().all(|c| c.is_ascii_digit()) {
            pages.insert(key.to_string(), parse_num::<i64>("a page count", &val) * page);
        }
    }
    let get = |k: &str| *pages.get(k).unwrap_or(&0);
    let mut mi = MemInfo { total, ..Default::default() };
    mi.free = get("Pages free") + get("Pages speculative");
    mi.cached = get("File-backed pages");
    mi.available = mi.free + get("Pages inactive") + get("Pages purgeable");
    mi.used = total - mi.available;
    for key in ["total", "used", "free"] {
        let pat = format!("{} = ", key);
        let Some(i) = swapusage.find(&pat) else { continue };
        let rest = &swapusage[i + pat.len()..];
        let num: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        let unit = match rest[num.len()..].chars().next() {
            Some('K') => 1024.0,
            Some('M') => 1048576.0,
            Some('G') => 1073741824.0,
            _ => continue,
        };
        let Ok(x) = num.parse::<f64>() else { continue };
        let bytes = (x * unit) as i64;
        match key { "total" => mi.swapTotal = bytes, "used" => mi.swapUsed = bytes, _ => mi.swapFree = bytes }
    }
    mi
}

pub fn morloc_shell_mem_info() -> MemInfo {
    if cfg!(target_os = "macos") {
        let total = parse_num::<i64>("hw.memsize", &capture_argv(&["sysctl", "-n", "hw.memsize"]));
        return parse_darwin_mem(total, &capture_argv(&["vm_stat"]), &capture_argv(&["sysctl", "-n", "vm.swapusage"]));
    }
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_else(|e| fail("memInfo", "/proc/meminfo", &e));
    let mut info: HashMap<String, i64> = HashMap::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            info.insert(k.trim_end_matches(':').to_string(), parse_num::<i64>("a memory size", v) * 1024);
        }
    }
    let get = |k: &str| *info.get(k).unwrap_or(&0);
    let mut mi = MemInfo {
        total: get("MemTotal"),
        free: get("MemFree"),
        buffers: get("Buffers"),
        cached: get("Cached"),
        swapTotal: get("SwapTotal"),
        swapFree: get("SwapFree"),
        ..Default::default()
    };
    mi.available = info.get("MemAvailable").copied().unwrap_or(mi.free);
    mi.used = mi.total - mi.free - mi.buffers - mi.cached;
    mi.swapUsed = mi.swapTotal - mi.swapFree;
    mi
}

// The (mount point, type) of a `mount` line, in the Linux form
// "dev on /path type ext4 (rw,...)" or the macOS form
// "dev on /path (apfs, local, ...)".
fn parse_mount_line(line: &str) -> Option<(String, String)> {
    let ons: Vec<usize> = line.match_indices(" on ").map(|(i, _)| i).filter(|&i| i >= 1).collect();
    for &on in &ons {
        let start = on + 4;
        for (t, _) in line.match_indices(" type ").collect::<Vec<_>>().into_iter().rev() {
            if t <= start { break; }
            let rest = &line[t + 6..];
            if let Some(sp) = rest.find(char::is_whitespace) {
                if sp >= 1 && rest[sp..].starts_with(" (") {
                    return Some((line[start..t].to_string(), rest[..sp].to_string()));
                }
            }
        }
    }
    for &on in &ons {
        let start = on + 4;
        for (p, _) in line.match_indices(" (").collect::<Vec<_>>().into_iter().rev() {
            if p <= start { break; }
            let ty: String = line[p + 2..].chars().take_while(|&c| c != ',' && c != ')').collect();
            if !ty.is_empty() {
                return Some((line[start..p].to_string(), ty));
            }
        }
    }
    None
}

// Mounted filesystems, from POSIX `df -P -k` and the `mount` listing.
pub fn morloc_shell_disk_info() -> Vec<DiskInfo> {
    let types: HashMap<String, String> = lines_of(&capture_argv(&["mount"]))
        .iter()
        .filter_map(|l| parse_mount_line(l))
        .collect();
    let mut result = Vec::new();
    for line in lines_of(&capture_argv(&["df", "-P", "-k"])).iter().skip(1) {
        let parts = split_ws(line, 6);
        if parts.len() < 6 {
            continue;
        }
        let (Ok(total), Ok(used), Ok(free)) = (parts[1].parse::<i64>(), parts[2].parse::<i64>(), parts[3].parse::<i64>())
            else { continue };
        let pct = parts[4].strip_suffix('%').unwrap_or(&parts[4]).parse::<f64>().unwrap_or(0.0);
        result.push(DiskInfo {
            mountPoint: parts[5].clone(),
            fsType: types.get(&parts[5]).cloned().unwrap_or_default(),
            total: total * 1024,
            used: used * 1024,
            free: free * 1024,
            usagePercent: pct,
        });
    }
    result
}

pub fn morloc_shell_load_avg() -> LoadInfo {
    let mut l = [0.0f64; 3];
    if unsafe { getloadavg(l.as_mut_ptr(), 3) } != 3 {
        panic!("loadAvg: the load averages cannot be read");
    }
    LoadInfo { load1: l[0], load5: l[1], load15: l[2] }
}

// ============================================================================
// K. Environment variables
// ============================================================================

fn check_var(what: &str, var: &str) {
    if var.is_empty() || var.contains('=') || var.contains('\0') {
        panic!("{}: '{}' is not a valid environment variable name", what, var);
    }
}

pub fn morloc_shell_get_env(var: &str) -> String {
    check_var("getEnv", var);
    match std::env::var_os(var) {
        Some(v) => os_to_string("getEnv", &v),
        None => panic!("Environment variable not set: {}", var),
    }
}

pub fn morloc_shell_set_env(var: &str, val: &str) {
    check_var("setEnv", var);
    if val.contains('\0') {
        panic!("setEnv: the value of '{}' holds a NUL byte", var);
    }
    std::env::set_var(var, val);
}

pub fn morloc_shell_unset_env(var: &str) {
    check_var("unsetEnv", var);
    std::env::remove_var(var);
}

pub fn morloc_shell_environ() -> Vec<(String, String)> {
    std::env::vars_os()
        .map(|(k, v)| {
            let k = os_to_string("environ", &k);
            let v = os_to_string(&format!("environ: the value of {}", k), &v);
            (k, v)
        })
        .collect()
}

pub fn morloc_shell_has_env(var: &str) -> bool {
    if var.is_empty() || var.contains('=') || var.contains('\0') {
        return false;
    }
    std::env::var_os(var).is_some()
}

}
