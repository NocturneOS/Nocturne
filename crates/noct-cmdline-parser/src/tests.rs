use crate::Cmdline;

#[test]
pub fn basic_test() {
    let st = "root=disk0:/ a=b b=1234567890 valueless c=def d=...!";

    let cmdline = Cmdline::new(st);
    let parts = cmdline.into_iter().collect::<Vec<_>>();

    assert_eq!(parts[0], ("root", Some("disk0:/")));
    assert_eq!(parts[1], ("a", Some("b")));
    assert_eq!(parts[2], ("b", Some("1234567890")));
    assert_eq!(parts[3], ("valueless", None));
    assert_eq!(parts[4], ("c", Some("def")));
    assert_eq!(parts[5], ("d", Some("...!")));
}

#[test]
pub fn more_whitespaces() {
    let st = "a=abcdef      d=...!";

    let cmdline = Cmdline::new(st);
    let parts = cmdline.into_iter().collect::<Vec<_>>();

    assert_eq!(parts[0], ("a", Some("abcdef")));
    assert_eq!(parts[1], ("d", Some("...!")));
}