    /// Red on 585a105. For `patch/redirect/mod.rs`, after
    /// `maven_pom_trusted_checksums_conflict`. Maven 4 reads user properties
    /// from `<root>/.mvn/maven-user.properties` and `<root>/.mvn/maven.properties`;
    /// a `-D` line of `.mvn/maven.config` wins over both. The same settings
    /// written as `-D` lines of `.mvn/maven.config` (the control) are kept.
    #[test]
    fn zz_red_maven4_user_properties_stand_against_the_resolver_lines() {
        const SETTINGS: [&str; 8] = [
            "aether.artifactResolver.postProcessor.trustedChecksums=true",
            "aether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256",
            "aether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=false",
            "aether.trustedChecksumsSource.summaryFile=true",
            "aether.trustedChecksumsSource.summaryFile.basedir=${session.rootDirectory}/.mvn/checksums",
            "aether.trustedChecksumsSource.summaryFile.originAware=true",
            "aether.remoteRepositoryFilter.prefixes=true",
            "aether.remoteRepositoryFilter.prefixes.basedir=${session.rootDirectory}/.mvn/rrf",
        ];
        let wrapper = "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/\
                       apache-maven/4.0.0-rc-7/apache-maven-4.0.0-rc-7-bin.zip\n";
        let mut overridden = Vec::new();
        for (file, text) in [
            (
                ".mvn/maven.config",
                SETTINGS.map(|s| format!("-D{s}\n")).concat(),
            ),
            (
                ".mvn/maven-user.properties",
                SETTINGS.map(|s| format!("{s}\n")).concat(),
            ),
            (
                ".mvn/maven.properties",
                SETTINGS.map(|s| format!("{s}\n")).concat(),
            ),
        ] {
            let mut files = BTreeMap::new();
            files.insert(
                "pom.xml".to_string(),
                pom_with_dep("\n      <version>1.7.36</version>", ""),
            );
            files.insert(MVN_WRAPPER_PROPERTIES.to_string(), wrapper.to_string());
            files.insert(file.to_string(), text.clone());
            let r = rewrite_registry_redirect(&files, &[maven_override()]);
            let config = r.files.get(MVN_CONFIG).cloned().unwrap_or_default();
            let added: Vec<&str> = config
                .lines()
                .filter(|l| !text.lines().any(|t| t == *l))
                .filter(|l| l.contains("aether."))
                .collect();
            if !added.is_empty() {
                overridden.push(format!(
                    "{file}: {} line(s) added to .mvn/maven.config, e.g. {}; warnings {:?}",
                    added.len(),
                    added[added.len() - 1],
                    warning_codes(&r)
                ));
            }
        }
        assert!(overridden.is_empty(), "{overridden:#?}");
    }

