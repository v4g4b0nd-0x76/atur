fn main() {
    let dir = std::env::args().nth(1).expect("dir");
    let host = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "example.com".into());
    let paths = atur_tracker::mitm::CaPaths::in_dir(dir);
    let (c, k) = atur_tracker::mitm::load_ca(&paths).unwrap();
    let (leaf, _) = atur_tracker::mitm::issue_leaf(&c, &k, &host).unwrap();
    print!("{leaf}");
}
