    /// Red on 585a105. Maven 4 names the installation settings `-is` /
    /// `--install-settings` (`-gs` is deprecated there) and the project
    /// settings `-ps` / `--project-settings`. For the end of the `tests`
    /// module of `crawlers/maven_crawler/settings_mirrors.rs`.
    #[test]
    fn zz_red_maven4_settings_options_are_read() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(&home).unwrap();
        write(&root.join("ci/settings.xml"), &settings(&[("corp", "*")]));
        write(
            &root.join(".mvn/wrapper/maven-wrapper.properties"),
            "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/\
             apache-maven/4.0.0-rc-7/apache-maven-4.0.0-rc-7-bin.zip\n",
        );
        let base = env(&[("HOME", &home)]);
        let sets =
            |config: &str| settings_mirror_sets(&base, Os::current(), None, &root, Some(config));
        let mut missed = Vec::new();
        for config in [
            "-s\nci/settings.xml\n",
            "-gs\nci/settings.xml\n",
            "-is\nci/settings.xml\n",
            "--install-settings=ci/settings.xml\n",
            "-ps\nci/settings.xml\n",
            "--project-settings=ci/settings.xml\n",
        ] {
            if captured(&sets(config)) != Some("corp") {
                missed.push(config);
            }
        }
        assert!(missed.is_empty(), "no mirror read for: {missed:?}");
    }
