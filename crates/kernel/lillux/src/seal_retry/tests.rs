use super::*;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;

const ALL: libc::c_int =
    libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;

fn busy() -> std::io::Error {
    std::io::Error::from_raw_os_error(libc::EBUSY)
}

fn sealable_file() -> std::fs::File {
    use std::os::fd::FromRawFd as _;
    let fd = unsafe {
        libc::memfd_create(
            c"seal-retry".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    assert!(fd >= 0);
    // SAFETY: memfd_create returned this uniquely owned descriptor.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    file.write_all(b"verified bytes").unwrap();
    file
}

#[test]
fn busy_answers_followed_by_success_leave_the_file_sealed_with_all_four_seals() {
    let file = sealable_file();
    let mut calls = 0;
    let mut pauses = Vec::new();
    add_seals_retrying_busy(
        || {
            calls += 1;
            if calls <= 3 {
                Err(busy())
            } else {
                add_seals_once(&file)
            }
        },
        |pause| pauses.push(pause),
    )
    .unwrap();
    assert_eq!(calls, 4);
    assert_eq!(
        pauses,
        [1, 2, 4].map(Duration::from_millis),
        "each busy answer waits the next pause"
    );
    let observed = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    assert_eq!(observed & ALL, ALL);
}

fn add_seals_once(file: &std::fs::File) -> std::io::Result<()> {
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, ALL) } < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[test]
fn busy_answers_past_the_bound_refuse_with_the_kernels_own_error() {
    let mut calls = 0;
    let error = add_seals_retrying_busy(
        || {
            calls += 1;
            Err(busy())
        },
        |_| {},
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EBUSY));
    assert_eq!(
        calls,
        BUSY_PAUSES_MS.len() + 1,
        "one try, then one per pause"
    );
}

#[test]
fn any_other_error_refuses_at_once() {
    let mut calls = 0;
    let error = add_seals_retrying_busy(
        || {
            calls += 1;
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        },
        |_| panic!("no pause for an error that is not busy"),
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    assert_eq!(calls, 1);
}

#[test]
fn a_file_that_takes_the_seals_is_sealed_on_the_first_try() {
    let file = sealable_file();
    add_seals(file.as_raw_fd(), ALL).unwrap();
    let observed = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    assert_eq!(observed & ALL, ALL);
}
