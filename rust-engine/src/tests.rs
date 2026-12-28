use super::*;

#[test]
fn malformed_inputs_are_errors() {
    for len in 0..1024 {
        let mut data = vec![0xff; len];
        if len >= 4 {
            data[..4].copy_from_slice(b"PK\x05\x06")
        }
        assert!(analyze(&data, false, None, &[]).is_err());
        assert!(resources::chunk(&data, 0).is_err());
        assert!(ninepatch::decode(&data).is_err());
    }
}
#[test]
fn names_cannot_escape() {
    let dir = std::env::temp_dir().join(format!("sudarshan-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let root = dir.join("new");
    let long = format!("assets/{}.js", "x".repeat(300));
    let deep = "d/".repeat(500) + "a.js";
    for bad in [
        "../outside",
        "res/../../outside",
        "assets/..\\..\\outside",
        "res/c:outside",
        "res/CON",
        "/outside",
        &long,
        &deep,
    ] {
        write(&root, bad, b"x").unwrap();
        assert_eq!(fs::read(root.join(local_path(bad))).unwrap(), b"x");
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn local_names_stay_apart_and_stay_put() {
    assert_eq!(
        local_path("res/layout-v21/Login 1.xml"),
        "res/layout-v21/Login 1.xml"
    );
    let odd = ["a?.js", "a*.js", "nul.js", "\u{905}.js", "", "..", "a."];
    let names: HashSet<_> = odd.map(local_path).into();
    assert_eq!(names.len(), odd.len());
    for name in names {
        assert_eq!(local_path(&name), name);
    }
}
#[test]
fn size_limits() {
    let mut data = [0; 32];
    data[0] = 1;
    data[2] = 28;
    data[4] = 32;
    data[8..12].copy_from_slice(&500_001u32.to_le_bytes());
    assert!(resources::Pool::parse(&data, &mut (48 * MB)).is_err());
    let mut zip = [0; 22];
    zip[0..4].copy_from_slice(b"PK\x05\x06");
    zip[10..12].copy_from_slice(&50_001u16.to_le_bytes());
    assert!(entries(&zip).err().unwrap().to_string().contains("count"));
}
#[test]
fn entropy_sample_matches_scoring_rules() {
    assert_eq!(
        dex::obfuscation(&["abcdefg".into(), "http://abc".into(), "1111111".into()]),
        0.5
    );
}

#[test]
fn xml_depth_limit() {
    let mut xml = vec![3, 0, 8, 0, 0, 0, 0, 0];
    // UTF-8 string pool containing "view".
    let mut pool = vec![0; 40];
    pool[0] = 1;
    pool[2] = 28;
    pool[4] = 40;
    pool[8] = 1;
    pool[17] = 1;
    pool[20] = 32;
    pool[32..38].copy_from_slice(b"\x04\x04view");
    xml.extend(pool);
    let mut node = vec![0; 36];
    node[0] = 2;
    node[1] = 1;
    node[2] = 16;
    node[4] = 36;
    node[24] = 20;
    node[26] = 20;
    for _ in 0..301 {
        xml.extend(&node)
    }
    let n = xml.len() as u32;
    xml[4..8].copy_from_slice(&n.to_le_bytes());
    assert!(
        xml::decode(&xml, &Resources::default(), false)
            .unwrap_err()
            .to_string()
            .contains("depth")
    );
}

#[test]
fn long_dex_strings_are_bounded_by_the_total_only() {
    let mut long = vec![b'a'; 3 * MB];
    long.push(0);
    let read = dex::string_pool(&[&long, b"b\0"], &dex::Memory::new()).unwrap();
    assert_eq!((read[0].len(), read[1].as_str()), (3 * MB, "b"));
    let memory = dex::Memory::new();
    let error = |data: &[&[u8]]| dex::string_pool(data, &memory).unwrap_err().to_string();
    assert!(error(&[b"no terminator"]).contains("unterminated"));
    let mut huge = vec![b'a'; 25 * MB];
    huge.push(0);
    assert!(error(&[&huge, &huge]).contains("string limit"));
    // Invalid bytes triple in size when decoded: 40 MB becomes 120 MB, and two
    // files share one allowance.
    let memory = dex::Memory::new();
    let mut invalid = vec![0xff; 40 * MB];
    invalid.push(0);
    assert!(dex::string_pool(&[&invalid], &memory).is_ok());
    let second = dex::string_pool(&[&invalid], &memory).unwrap_err();
    assert!(second.to_string().contains("DEX output limit"));
}

#[test]
fn classes_sharing_a_long_name_are_charged_for_every_copy() {
    let bank = regex::Regex::new("bank").unwrap();
    let memory = dex::Memory::new();
    let data = dex::same_named_classes(&"a".repeat(100_000), 200);
    let parse = || dex::parse_bytes(&data, &bank, &memory);
    assert_eq!(parse().unwrap().classes.len(), 200);
    let error = (0..20).find_map(|_| parse().err()).unwrap();
    assert!(error.to_string().contains("DEX output limit"));
}

#[test]
fn a_value_for_newer_phones_replaces_the_default() {
    let config = |sdk: u8, language: u8| {
        let mut c = [0; 56];
        (c[0], c[8], c[24]) = (56, language, sdk);
        resources::fit(&c)
    };
    assert!(config(21, 0) > config(1, 0) && config(1, 0) > config(0, 0));
    assert!(config(0, 0) > config(0, b'h') && config(21, b'h') == 0 && config(99, 0) == 0);
}

#[test]
fn escaped_text_is_always_valid_xml() {
    assert_eq!(
        resources::escape("a\u{1}\u{ffff}\u{fffe}<é>\n"),
        "a&lt;é&gt;\n"
    );
}

#[test]
fn a_script_is_found_however_its_address_is_written() {
    let sources = |page: &str| {
        let mut found = vec![];
        decode::sources(page.as_bytes(), |name| found.push(name.to_owned()));
        found
    };
    for (tag, name) in [
        (r#"<script src="/assets/app.js">"#, "app.js"),
        ("<SCRIPT defer SRC = 'a/b.dat?v=1#x'>", "b.dat"),
        ("<script/src=app.dat>", "app.dat"),
        (r#"<script src="/a/app%2edat">"#, "app.dat"),
        (r#"<script src="/a/app&#46;dat">"#, "app.dat"),
        (r#"<script src="/a/app&#x2E;dat">"#, "app.dat"),
        (r#"<script src="&sol;app&period;dat">"#, "app.dat"),
        (
            r#"<script title=">" type="module" src="/a/app.dat">"#,
            "app.dat",
        ),
        (r#"<script src=" /a/my app.dat ">"#, "my app.dat"),
        ("<script\n  data-x='<'\n  src\n=\napp.dat\n>", "app.dat"),
    ] {
        assert_eq!(sources(tag), [name], "{tag}");
    }
    // Decoys that move the start of the tag or of the quoted value.
    for decoy in [
        "<!-- <script x=\" -->",
        "<!-- src=\" -->",
        "<a title='<script x=\"'>",
    ] {
        let found = sources(&format!("{decoy}<script src=\"a.dat\"></script>"));
        assert!(found.contains(&"a.dat".into()), "{decoy}");
    }
    let many = sources(&"<script src=a.js></script><script src=\"b".repeat(100_000));
    assert!(!many.is_empty());
    sources(&"src=\"src='src=".repeat(200_000));
}
