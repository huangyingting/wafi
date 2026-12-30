//! Inline virtual-patch `SecRule` validation without host filesystem access.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::{Error, Result, SourceLocation};

use super::action::{self, Action, DataAction, DisruptiveAction, FlowAction, MetadataAction};
use super::directive::Directive;
use super::lexer::{Lexer, TokenKind};
use super::operator::OperatorName;
use super::{Parser, ParserHost};

/// Validate an untrusted inline SecLang virtual patch without touching the
/// host filesystem and return its parsed action-level rule ID. Enforces that
/// `rule` parses into exactly one standalone `SecRule` directive with exactly
/// one numeric `id:` action and valid transformations (no `Include`,
/// `SecRuleEngine`, `SecAction`, chained continuation, or extra directives) and
/// uses no filesystem-reading or external-lookup operators (`@pmFromFile`,
/// `@pmf`, `@ipMatchFromFile`, `@ipMatchF`, `@inspectFile`, `@geoLookup`,
/// `@rbl`, `@gsbLookup`, `@validateDtd`, `@validateSchema`, `@fuzzyHash`).
pub fn validate_inline_secrule(rule: &str) -> Result<u64> {
    struct NoFsHost;

    impl ParserHost for NoFsHost {
        fn includes(
            &self,
            _declaring_file: Option<&Path>,
            _operand: &Path,
        ) -> Result<Vec<PathBuf>> {
            Err(Error::Parse {
                message: "Include directives are forbidden in inline rules".to_string(),
                location: "1:1".to_string(),
                source_text: None,
            })
        }

        fn data_file(&self, _declaring_file: Option<&Path>, _operand: &Path) -> Result<PathBuf> {
            Err(Error::Parse {
                message: "filesystem data files are forbidden in inline rules".to_string(),
                location: "1:1".to_string(),
                source_text: None,
            })
        }

        fn unknown_directive(
            &self,
            name: &str,
            _argument: &str,
            location: &SourceLocation,
        ) -> Result<()> {
            Err(Error::Parse {
                message: format!("directive '{name}' is forbidden in inline rules"),
                location: location.to_string(),
                source_text: None,
            })
        }
    }

    // Reject trailing backslash continuations (`#SecAction \`, `... \`) so
    // concatenating independently validated inline rules with `\n` can never
    // swallow or comment out a subsequent rule.
    if rule.trim_end().ends_with('\\') {
        return Err(Error::Parse {
            message: "inline SecRule must not end with a trailing backslash continuation"
                .to_string(),
            location: "1:1".to_string(),
            source_text: None,
        });
    }

    // Every quoted value in the SecRule action list must be closed and declare
    // at most one `id:` action (restricting this check to the action-list token
    // — the 4th token after `SecRule <vars> <operator>` — so operator regexes
    // containing quotes/apostrophes are never misclassified as action lists).
    let mut lexer = Lexer::new(rule);
    let mut tokens = Vec::new();
    while let Some(token) = lexer.next_token() {
        if !matches!(
            token.kind,
            TokenKind::Newline | TokenKind::Comment | TokenKind::Eof
        ) {
            tokens.push(token);
        }
    }
    if let Some(action_token) = tokens.get(3) {
        if let TokenKind::QuotedString(text) | TokenKind::Word(text) = &action_token.kind {
            if action::leaves_quote_open(text) {
                return Err(Error::Parse {
                    message: "inline SecRule has an unclosed quote in its actions".to_string(),
                    location: format!("{}:{}", action_token.line, action_token.column),
                    source_text: None,
                });
            }
            // One `id` (the parsed rule keeps only the last of several).
            let ids = action::parse_actions(text).map_or(0, |actions| {
                actions
                    .iter()
                    .filter(|a| matches!(a, Action::Metadata(MetadataAction::Id(_))))
                    .count()
            });
            if ids > 1 {
                return Err(Error::Parse {
                    message: "inline SecRule must declare only one id: action".to_string(),
                    location: format!("{}:{}", action_token.line, action_token.column),
                    source_text: None,
                });
            }
        }
    }
    let mut parser = Parser::new().with_host(Arc::new(NoFsHost));
    parser.parse(rule)?;
    let directives = parser.directives();
    if directives.len() != 1 {
        return Err(Error::Parse {
            message: format!(
                "inline patch must contain exactly one SecRule directive (got {})",
                directives.len()
            ),
            location: "1:1".to_string(),
            source_text: None,
        });
    }
    let sec_rule = match &directives[0] {
        Directive::SecRule(r) => r,
        _ => {
            return Err(Error::Parse {
                message: "inline patch must be a single SecRule directive".to_string(),
                location: "1:1".to_string(),
                source_text: None,
            });
        }
    };
    if matches!(
        sec_rule.operator.name,
        OperatorName::PmFromFile
            | OperatorName::Pmf
            | OperatorName::PmFromDataset
            | OperatorName::IpMatchFromFile
            | OperatorName::IpMatchF
            | OperatorName::IpMatchFromDataset
            | OperatorName::RestPath
            | OperatorName::InspectFile
            | OperatorName::GeoLookup
            | OperatorName::Rbl
            | OperatorName::GsbLookup
            | OperatorName::ValidateDtd
            | OperatorName::ValidateSchema
            | OperatorName::FuzzyHash
    ) {
        return Err(Error::Parse {
            message: format!(
                "operator '@{:?}' is forbidden in inline rules",
                sec_rule.operator.name
            ),
            location: sec_rule.location.to_string(),
            source_text: None,
        });
    }
    let mut rule_id: Option<u64> = None;
    let mut transforms = Vec::new();
    for action in &sec_rule.actions {
        match action {
            Action::Flow(FlowAction::Chain | FlowAction::Skip(_) | FlowAction::SkipAfter(_)) => {
                return Err(Error::Parse {
                    message:
                        "flow-altering actions (chain/skip/skipAfter) are forbidden in inline rules"
                            .to_string(),
                    location: sec_rule.location.to_string(),
                    source_text: None,
                });
            }
            Action::Control(_) => {
                return Err(Error::Parse {
                    message: "ctl: actions are forbidden in inline rules".to_string(),
                    location: sec_rule.location.to_string(),
                    source_text: None,
                });
            }
            Action::Disruptive(
                DisruptiveAction::Allow
                | DisruptiveAction::AllowPhase
                | DisruptiveAction::AllowRequest,
            ) => {
                return Err(Error::Parse {
                    message: "allow actions are forbidden in inline rules".to_string(),
                    location: sec_rule.location.to_string(),
                    source_text: None,
                });
            }
            Action::Data(DataAction::Capture) => {}
            Action::Data(_) => {
                return Err(Error::Parse {
                    message: "state-mutating data actions (setvar/initcol/exec/...) are forbidden in inline rules".to_string(),
                    location: sec_rule.location.to_string(),
                    source_text: None,
                });
            }
            Action::Metadata(MetadataAction::Id(id)) => {
                if rule_id.is_some() {
                    return Err(Error::Parse {
                        message: "inline SecRule must declare only one id: action".to_string(),
                        location: sec_rule.location.to_string(),
                        source_text: None,
                    });
                }
                rule_id = Some(*id);
            }
            Action::Transformation(name) => transforms.push(name.clone()),
            _ => {}
        }
    }
    let rule_id = rule_id.ok_or_else(|| Error::Parse {
        message: "inline SecRule must declare an id: action".to_string(),
        location: sec_rule.location.to_string(),
        source_text: None,
    })?;
    crate::transformations::TransformationPipeline::from_names(&transforms)?;
    crate::operators::compile_operator(&sec_rule.operator)?;
    Ok(rule_id)
}
