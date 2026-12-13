//! Local names derived from remote paths.

use wpnp_transfer::names::safe_file_name;

#[test]
fn only_the_last_component_survives() {
    assert_eq!(safe_file_name(b"share\\music\\song.mp3"), "song.mp3");
    assert_eq!(safe_file_name(b"..\\..\\etc\\passwd"), "passwd");
    assert_eq!(safe_file_name(b"a/b/../c.txt"), "c.txt");
    assert_eq!(safe_file_name(b"dir\\"), "download");
}

#[test]
fn hidden_and_special_names_are_defused() {
    assert_eq!(safe_file_name(b"share\\.bashrc"), "bashrc");
    assert_eq!(safe_file_name(b"...\\.. "), "download");
    assert_eq!(safe_file_name(b".."), "download");
    assert_eq!(safe_file_name(b"x\\name. . "), "name");
    assert_eq!(safe_file_name(b"a<b>:c|d?e*f\"g"), "a_b__c_d_e_f_g");
    assert_eq!(safe_file_name(b"bell\x07.txt"), "bell_.txt");
}

#[test]
fn reserved_device_names_and_the_part_suffix_are_not_produced() {
    assert_eq!(safe_file_name(b"CON"), "_CON");
    assert_eq!(safe_file_name(b"nul.txt"), "_nul.txt");
    assert_eq!(safe_file_name(b"x\\Com1.mp3"), "_Com1.mp3");
    assert_eq!(safe_file_name(b"COM0"), "COM0");
    assert_eq!(safe_file_name(b"console.txt"), "console.txt");
    assert_eq!(safe_file_name(b"movie.wpnp-part"), "movie.wpnp-part_");
}

#[test]
fn names_are_decoded_from_cp1252_and_bounded() {
    assert_eq!(safe_file_name(b"caf\xE9.mp3"), "caf\u{e9}.mp3");
    let long = vec![b'a'; 1000];
    assert!(safe_file_name(&long).len() <= 200);
}
