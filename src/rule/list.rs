pub fn parse_list_rules(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'))
        .map(normalize_list_rule)
        .collect()
}

fn normalize_list_rule(raw_rule: &str) -> String {
    if raw_rule.contains(',') {
        raw_rule.to_string()
    } else {
        format!("DOMAIN-SUFFIX,{raw_rule}")
    }
}

#[cfg(test)]
mod tests {
    use super::parse_list_rules;

    #[test]
    fn keeps_explicit_rule_prefixes() {
        let rules = parse_list_rules("DOMAIN,example.com\nIP-CIDR,1.1.1.1/32,no-resolve\n");

        assert_eq!(
            rules,
            vec![
                "DOMAIN,example.com".to_string(),
                "IP-CIDR,1.1.1.1/32,no-resolve".to_string(),
            ]
        );
    }

    #[test]
    fn upgrades_bare_domains_to_domain_suffix_rules() {
        let rules = parse_list_rules("bangumi.moe\n");

        assert_eq!(rules, vec!["DOMAIN-SUFFIX,bangumi.moe".to_string()]);
    }
}
