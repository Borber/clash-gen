pub mod groups;
pub mod proxies;
pub mod rules;

use crate::{
    config::AppConfig,
    fetch::{CacheNamespace, RemoteFetcher, http::FetchResult},
    input, merge,
    node::{self, CanonicalNode, NodeParseFailure, ParsedSubscription, SubscriptionFormat},
    render, rule, verify,
};
use anyhow::{Context, Result};
use futures::future::join_all;
use serde::Serialize;

#[derive(Debug)]
pub struct CompileInputs {
    pub static_template: String,
    pub base: input::BaseDocument,
    pub rule_ast: rule::ast::RuleConfigAst,
    pub rule_fetch: FetchResult,
    pub compiled_rules: rules::CompiledRules,
    pub direct_nodes: Vec<CanonicalNode>,
    pub subscription_nodes: Vec<CanonicalNode>,
    pub final_nodes: Vec<CanonicalNode>,
    pub dedup_report: merge::dedup::DedupResult,
    pub rename_report: merge::rename::RenameResult,
    pub compiled_proxy_count: usize,
    pub compiled_group_count: usize,
    pub render_result: render::yaml::RenderResult,
    pub subscription_inputs: Vec<ParsedSubscriptionInput>,
    pub node_parse_failures: Vec<NodeParseFailure>,
    pub failed_subscriptions: Vec<FailedFetch>,
}

#[derive(Debug)]
pub struct ParsedSubscriptionInput {
    pub fetched: FetchResult,
    pub parsed: ParsedSubscription,
}

#[derive(Debug, Serialize)]
pub struct BuildReport {
    pub static_template_bytes: usize,
    pub rule_body_bytes: usize,
    pub subscription_body_bytes_total: usize,
    pub base_file: String,
    pub direct_link_count: usize,
    pub subscription_url_count: usize,
    pub unknown_line_count: usize,
    pub direct_node_count: usize,
    pub subscription_node_count: usize,
    pub total_node_count: usize,
    pub deduped_node_count: usize,
    pub duplicate_node_count: usize,
    pub renamed_node_count: usize,
    pub compiled_proxy_count: usize,
    pub compiled_rule_count: usize,
    pub compiled_group_count: usize,
    pub output_bytes: usize,
    pub node_parse_failures: Vec<NodeParseFailure>,
    pub ruleset_count: usize,
    pub custom_proxy_group_count: usize,
    pub enable_rule_generator: bool,
    pub overwrite_original_rules: bool,
    pub rule_fetch: FetchSummary,
    pub rule_source_reports: Vec<rules::RuleSourceReport>,
    pub rule_source_failures: Vec<rules::RuleSourceFailure>,
    pub subscriptions: Vec<SubscriptionSummary>,
    pub failed_subscriptions: Vec<FailedFetch>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchSummary {
    pub url: String,
    pub user_agent: String,
    pub bytes: usize,
    pub from_cache: bool,
    pub stale: bool,
}

impl From<&FetchResult> for FetchSummary {
    fn from(f: &FetchResult) -> Self {
        Self {
            url: f.url.clone(),
            user_agent: f.user_agent.clone(),
            bytes: f.bytes,
            from_cache: f.from_cache,
            stale: f.stale,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionSummary {
    pub url: String,
    pub user_agent: String,
    pub bytes: usize,
    pub from_cache: bool,
    pub stale: bool,
    pub format: SubscriptionFormat,
    pub node_count: usize,
    pub parse_failure_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FailedFetch {
    pub url: String,
    pub error: String,
}

impl CompileInputs {
    pub fn report(&self) -> BuildReport {
        BuildReport {
            static_template_bytes: self.static_template.len(),
            rule_body_bytes: self.rule_fetch.body.len(),
            subscription_body_bytes_total: self
                .subscription_inputs
                .iter()
                .map(|entry| entry.fetched.body.len())
                .sum(),
            base_file: self.base.file.display().to_string(),
            direct_link_count: self.base.direct_links.len(),
            subscription_url_count: self.base.subscription_urls.len(),
            unknown_line_count: self.base.unknown_lines.len(),
            direct_node_count: self.direct_nodes.len(),
            subscription_node_count: self.subscription_nodes.len(),
            total_node_count: self.direct_nodes.len() + self.subscription_nodes.len(),
            deduped_node_count: self.final_nodes.len(),
            duplicate_node_count: self.dedup_report.dropped.len(),
            renamed_node_count: self.rename_report.renamed.len(),
            compiled_proxy_count: self.compiled_proxy_count,
            compiled_rule_count: self.compiled_rules.rules.len(),
            compiled_group_count: self.compiled_group_count,
            output_bytes: self.render_result.bytes,
            node_parse_failures: self.node_parse_failures.clone(),
            ruleset_count: self.rule_ast.rulesets.len(),
            custom_proxy_group_count: self.rule_ast.custom_proxy_groups.len(),
            enable_rule_generator: self.rule_ast.flags.enable_rule_generator,
            overwrite_original_rules: self.rule_ast.flags.overwrite_original_rules,
            rule_fetch: FetchSummary::from(&self.rule_fetch),
            rule_source_reports: self.compiled_rules.source_reports.clone(),
            rule_source_failures: self.compiled_rules.source_failures.clone(),
            subscriptions: self
                .subscription_inputs
                .iter()
                .map(|entry| SubscriptionSummary {
                    url: entry.fetched.url.clone(),
                    user_agent: entry.fetched.user_agent.clone(),
                    bytes: entry.fetched.bytes,
                    from_cache: entry.fetched.from_cache,
                    stale: entry.fetched.stale,
                    format: entry.parsed.format.clone(),
                    node_count: entry.parsed.nodes.len(),
                    parse_failure_count: entry.parsed.failures.len(),
                })
                .collect(),
            failed_subscriptions: self.failed_subscriptions.clone(),
        }
    }
}

pub async fn run_build(config: &AppConfig) -> Result<CompileInputs> {
    let base = input::parse_base_file(&config.input.base_file)?;
    let static_template = tokio::fs::read_to_string(&config.template.static_file)
        .await
        .with_context(|| {
            format!(
                "failed to read static template: {}",
                config.template.static_file.display()
            )
        })?;

    let base_source = config.input.base_file.display().to_string();
    let mut direct_nodes = Vec::new();
    let mut node_parse_failures = Vec::new();

    for entry in &base.direct_links {
        match node::parse_direct_link(&entry.raw, &base_source, entry.line_number) {
            Ok(node) => direct_nodes.push(node),
            Err(error) => node_parse_failures.push(NodeParseFailure {
                source: base_source.clone(),
                kind: "DirectLink".to_string(),
                detail: error.to_string(),
                line_number: Some(entry.line_number),
            }),
        }
    }

    let fetcher = RemoteFetcher::new(config.cache.clone())?;
    let fetched_rule = fetcher
        .fetch_text(config.input.rule_config.as_str(), CacheNamespace::Rule)
        .await?;
    let rule_config = rule::parse_rule_config(&fetched_rule.body)?;

    verify::verify_build_inputs(&base, &rule_config)?;

    let rules_future = rules::compile_rules(&fetcher, &rule_config.rulesets);
    let subscriptions_future = async {
        let subscription_jobs = base.subscription_urls.iter().map(|entry| {
            let fetcher = fetcher.clone();
            let url = entry.raw.clone();
            async move {
                (
                    url.clone(),
                    fetcher.fetch_text(&url, CacheNamespace::Subscription).await,
                )
            }
        });

        let mut subscription_inputs = Vec::new();
        let mut subscription_nodes = Vec::new();
        let mut node_parse_failures = Vec::new();
        let mut failed_subscriptions = Vec::new();

        for result in join_all(subscription_jobs).await {
            match result {
                (_url, Ok(fetch)) => match node::parse_subscription(&fetch.body, &fetch.url) {
                    Ok(parsed) => {
                        subscription_nodes.extend(parsed.nodes.clone());
                        node_parse_failures.extend(parsed.failures.clone());
                        subscription_inputs.push(ParsedSubscriptionInput {
                            fetched: fetch,
                            parsed,
                        });
                    }
                    Err(error) => failed_subscriptions.push(FailedFetch {
                        url: fetch.url,
                        error: format!("subscription parse failed: {error}"),
                    }),
                },
                (url, Err(error)) => failed_subscriptions.push(FailedFetch {
                    url,
                    error: error.to_string(),
                }),
            }
        }

        (
            subscription_inputs,
            subscription_nodes,
            node_parse_failures,
            failed_subscriptions,
        )
    };

    let (compiled_rules, subscriptions_result) = tokio::join!(rules_future, subscriptions_future);
    let compiled_rules = compiled_rules?;
    let (
        subscription_inputs,
        subscription_nodes,
        subscription_parse_failures,
        failed_subscriptions,
    ) = subscriptions_result;

    node_parse_failures.extend(subscription_parse_failures);

    let mut source_order = std::collections::HashMap::new();
    for entry in &base.subscription_urls {
        source_order.insert(entry.raw.clone(), entry.line_number);
    }

    let parsed_nodes = direct_nodes
        .iter()
        .cloned()
        .chain(subscription_nodes.iter().cloned())
        .collect();
    let dedup_report = merge::dedup::dedup_nodes(parsed_nodes, &source_order);
    let rename_report = merge::rename::rename_nodes(dedup_report.kept_nodes.clone());
    let final_nodes = rename_report.nodes.clone();
    let compiled_proxies = proxies::compile_proxies(&final_nodes);
    let compiled_groups = groups::compile_groups(&rule_config.custom_proxy_groups, &final_nodes)?;

    verify::verify_render_targets(&final_nodes, &compiled_groups, &compiled_rules.rules)?;
    let render_result = render::yaml::render(
        &static_template,
        &compiled_proxies,
        &compiled_groups,
        &compiled_rules.rules,
    )?;

    Ok(CompileInputs {
        static_template,
        base,
        rule_ast: rule_config,
        rule_fetch: fetched_rule,
        compiled_rules,
        direct_nodes,
        subscription_nodes,
        final_nodes,
        dedup_report,
        rename_report,
        compiled_proxy_count: compiled_proxies.len(),
        compiled_group_count: compiled_groups.len(),
        render_result,
        subscription_inputs,
        node_parse_failures,
        failed_subscriptions,
    })
}
