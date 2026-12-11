// 이것을 실패시키는 것: 이름을 첫 점에서 자르지 않는 것(이 Mac의 이름에는 점이 있다), 다른 이름을 내는 것.
#[test]
fn the_host_name_is_the_node_name_up_to_its_first_dot() {
    let out = std::process::Command::new("uname")
        .arg("-n")
        .output()
        .unwrap();
    let node = String::from_utf8(out.stdout).unwrap();
    let short = node
        .trim_end()
        .split('.')
        .next()
        .unwrap()
        .as_bytes()
        .to_vec();
    assert_eq!(super::host_name(), Some(short));
}
