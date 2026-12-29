//! SecRule parser module.
//!
//! This module handles parsing of ModSecurity configuration directives including:
//! - SecRule: The main rule directive
//! - SecAction: Actions without matching
//! - SecMarker: Named markers for skipAfter
//! - SecRuleEngine: Enable/disable rule processing
//! - Include: File inclusion
//!
//! ## SecRule Syntax
//!
//! ```text
//! SecRule VARIABLES "OPERATOR" "ACTIONS"
//! ```
//!
//! Where:
//! - VARIABLES: Comma-separated list of variables to inspect
//! - OPERATOR: Pattern to match (e.g., @rx, @contains)
//! - ACTIONS: Comma-separated list of actions (e.g., id:1,deny,log)

mod action;
mod directive;
mod lexer;
mod operator;
mod variable;

pub use action::{
    parse_actions, Action, ControlAction, DataAction, DisruptiveAction, FlowAction, LoggingAction,
    MetadataAction, SetVarSpec, SetVarValue,
};
pub use directive::{
    AuditDirective, BodyLimitAction, Directive, RuleEngineMode, RuleIdSelector, SecAction,
    SecMarker, SecRule, UnicodeMapFile, UpdateTargetById, UpdateTargetByMetadata, XmlArgsMode,
};
pub use lexer::{Lexer, Token, TokenKind};
pub use operator::{OperatorName, OperatorSpec};
pub(crate) use variable::parse_single_variable;
pub use variable::{Selection, TargetExclusion, VariableName, VariableSpec, XmlTarget};

use crate::error::{Error, Result, SourceLocation};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// How deeply Include directives may nest. ModSecurity v3 has no limit; the
// number is the one Coraza uses, applied to nesting so that any number of
// sibling includes stays loadable.
const MAX_INCLUDE_DEPTH: usize = 100;

/// What the application that loads a configuration decides about it: where
/// the files it names are, and what a directive that is the application's
/// own means. Called only while a configuration is parsed.
///
/// An application that keeps its rules somewhere other than under the
/// paths they are written with, in an archive or a staging directory,
/// resolves them here, and one with directives of its own takes them
/// instead of having them skipped with a warning.
pub trait ParserHost: Send + Sync {
    /// A file is about to be parsed with these contents: one given to
    /// [`Parser::parse_file`] or [`Parser::parse_glob`], or included. An
    /// application can keep the source of its rules without reading the
    /// files again.
    fn parsed_file(&self, _path: &Path, _contents: &str) {}

    /// The files an `Include` operand names, in the order to read them.
    /// `declaring_file` is the file the directive is in, or `None` for one
    /// in a string. The default uses the parser's normal working-directory-first
    /// include resolution, then tries beside the declaring file.
    fn includes(&self, declaring_file: Option<&Path>, operand: &Path) -> Result<Vec<PathBuf>> {
        let mut parser = Parser::new();
        parser.location.file = declaring_file.map(Path::to_path_buf);
        parser
            .resolve_include(&operand.to_string_lossy())
            .map(|(_, files)| files)
    }

    /// The file a `@pmFromFile` or `@ipMatchFromFile` operand or a
    /// `SecUnicodeMapFile` directive names. `declaring_file` is the file the
    /// rule or directive is in. The default tries a relative path beside that
    /// file when it exists, otherwise retains the operand.
    fn data_file(&self, declaring_file: Option<&Path>, operand: &Path) -> Result<PathBuf> {
        Ok(resolve_data_file(declaring_file, operand))
    }

    /// A directive the parser does not know, with the rest of its line.
    /// `Ok` accepts it as the application's own; an error fails the parse,
    /// and should name `location`. As the parser learns additional directives,
    /// they stop reaching this callback; it only receives unrecognized names.
    fn unknown_directive(
        &self,
        name: &str,
        argument: &str,
        location: &SourceLocation,
    ) -> Result<()>;
}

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

/// Parser for ModSecurity configuration files.
pub struct Parser {
    /// Who resolves files and takes unknown directives, if not the parser.
    host: Option<Arc<dyn ParserHost>>,
    /// Parsed directives.
    directives: Vec<Directive>,
    /// Canonical paths of the included files currently being read, outermost
    /// first.
    include_stack: Vec<PathBuf>,
    /// Current source location for error reporting.
    location: SourceLocation,
    /// Default actions to apply to rules, keyed by the phase they configure.
    ///
    /// `SecDefaultAction` is per-phase in ModSecurity -- CRS issues one for
    /// each of the five phases -- so a single flat list would let the last
    /// directive parsed govern every phase.
    default_actions: HashMap<u8, Vec<Action>>,
    /// The phase of the chain the next `SecRule` continues, if the last one
    /// asked for `chain`. v3 gives a link its starter's phase as it is added
    /// (`Driver::addSecRule`, `src/parser/driver.cc`), so a link inherits
    /// that phase's defaults.
    open_chain_phase: Option<u8>,
    /// The `SecDataset` lists defined so far, by name.
    datasets: HashMap<String, Vec<String>>,
    /// `SecIgnoreRuleCompilationErrors On` (Coraza): a rule that does not
    /// load is left out, with its whole chain, instead of failing the load.
    ignore_rule_errors: bool,
    /// Positions of the open chain's rule directives among `directives`.
    chain_indices: Vec<usize>,
    /// The rest of a chain a faulty rule broke is being left out.
    dropping_chain: bool,
}

impl Parser {
    /// Create a new parser.
    pub fn new() -> Self {
        Self {
            host: None,
            directives: Vec::new(),
            include_stack: Vec::new(),
            location: SourceLocation::default(),
            default_actions: HashMap::new(),
            open_chain_phase: None,
            datasets: HashMap::new(),
            ignore_rule_errors: false,
            chain_indices: Vec::new(),
            dropping_chain: false,
        }
    }

    /// Leave the files a configuration names and the directives the parser
    /// does not know to `host`.
    pub fn with_host(mut self, host: Arc<dyn ParserHost>) -> Self {
        self.host = Some(host);
        self
    }

    /// Append one caller-supplied source atomically. Included files participate
    /// in the same append, so rollback only needs a single checkpoint.
    fn try_append(&mut self, parse: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let count = self.directives.len();
        let defaults = self.default_actions.clone();
        let open_chain_phase = self.open_chain_phase;
        let chain_indices = self.chain_indices.clone();
        let dropping_chain = self.dropping_chain;
        let location = self.location.clone();
        if let Err(error) = parse(self) {
            self.directives.truncate(count);
            self.default_actions = defaults;
            self.open_chain_phase = open_chain_phase;
            self.chain_indices = chain_indices;
            self.dropping_chain = dropping_chain;
            self.location = location;
            return Err(error);
        }
        Ok(())
    }

    /// Parse a configuration string.
    pub fn parse(&mut self, input: &str) -> Result<()> {
        self.parse_with_location(input, None)
    }

    /// Parse a configuration string with file location.
    pub fn parse_with_location(&mut self, input: &str, file: Option<&Path>) -> Result<()> {
        self.try_append(|parser| parser.parse_input(input, file))
    }

    fn parse_input(&mut self, input: &str, file: Option<&Path>) -> Result<()> {
        self.location.file = file.map(|p| p.to_path_buf());
        self.location.line = 1;
        self.location.column = 1;

        let mut lexer = Lexer::new(input);

        while let Some(token) = lexer.next_top_level_token() {
            self.location.line = token.line;
            self.location.column = token.column;

            match token.kind {
                TokenKind::Directive(name) => {
                    let start = lexer.offset();
                    let in_chain = self.open_chain_phase.is_some();
                    match self.parse_directive(&name, &mut lexer) {
                        Ok(directive) => self.add_directive(directive, in_chain),
                        Err(error)
                            if self.ignore_rule_errors
                                && (name.eq_ignore_ascii_case("SecRule")
                                    || name.eq_ignore_ascii_case("SecAction")) =>
                        {
                            if !lexer.is_at_logical_line_start() {
                                self.skip_to_end_of_line(&mut lexer);
                            }
                            self.leave_out_rule(
                                &error,
                                lexer.read_since(start),
                                name.eq_ignore_ascii_case("SecAction"),
                                in_chain,
                            );
                        }
                        Err(error) => return Err(error),
                    }
                }
                TokenKind::Comment => {
                    // Skip comments
                }
                TokenKind::Newline => {
                    // Skip blank lines
                }
                _ => {
                    return Err(Error::parse(
                        format!("unexpected token: {:?}", token.kind),
                        self.location.to_string(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Add a parsed directive, unless it is a link of a chain a faulty rule
    /// broke (`SecIgnoreRuleCompilationErrors`), which a marker or `SecAction` ends.
    fn add_directive(&mut self, directive: Directive, in_chain: bool) {
        let is_sec_rule = matches!(directive, Directive::SecRule(_));
        if self.dropping_chain {
            if is_sec_rule {
                if self.open_chain_phase.is_none() {
                    self.dropping_chain = false;
                }
                return;
            }
            if matches!(directive, Directive::SecMarker(_) | Directive::SecAction(_)) {
                self.dropping_chain = false;
                self.open_chain_phase = None;
                self.chain_indices.clear();
            }
            self.directives.push(directive);
            return;
        }
        if is_sec_rule {
            if !in_chain {
                self.chain_indices.clear();
            }
            if self.open_chain_phase.is_some() {
                self.chain_indices.push(self.directives.len());
            } else {
                self.chain_indices.clear();
            }
        } else if matches!(directive, Directive::SecMarker(_) | Directive::SecAction(_)) {
            self.open_chain_phase = None;
            self.chain_indices.clear();
        }
        self.directives.push(directive);
    }

    /// Leave out a rule that did not load (`SecIgnoreRuleCompilationErrors`,
    /// as Coraza): its chain with it, the links before it and, when it says
    /// `chain`, the links after it.
    fn leave_out_rule(&mut self, error: &Error, text: &str, is_sec_action: bool, in_chain: bool) {
        tracing::warn!(
            location = %self.location,
            %error,
            "rule left out (SecIgnoreRuleCompilationErrors On): it does not load"
        );
        if in_chain && !self.dropping_chain {
            for idx in self.chain_indices.drain(..).rev() {
                if idx < self.directives.len() {
                    self.directives.remove(idx);
                }
            }
        } else {
            self.chain_indices.clear();
        }
        let declares_chain = failed_rule_declares_chain(text, is_sec_action, in_chain);
        self.dropping_chain = declares_chain;
        self.open_chain_phase = declares_chain.then_some(DEFAULT_PHASE);
    }

    /// Parse a configuration file.
    pub fn parse_file(&mut self, path: &Path) -> Result<()> {
        self.try_append(|parser| parser.read_file(path))
    }

    fn read_file(&mut self, path: &Path) -> Result<()> {
        let content = std::fs::read_to_string(path).map_err(|e| Error::RuleFileLoad {
            path: path.to_path_buf(),
            source: e,
        })?;
        if let Some(host) = &self.host {
            host.parsed_file(path, &content);
        }
        self.parse_input(&content, Some(path))
    }

    /// Parse files matching a glob pattern.
    pub fn parse_glob(&mut self, pattern: &str) -> Result<()> {
        self.try_append(|parser| parser.read_glob(pattern))
    }

    fn read_glob(&mut self, pattern: &str) -> Result<()> {
        glob_files(pattern)?
            .iter()
            .try_for_each(|path| self.read_file(path))
    }

    /// Get the parsed directives.
    pub fn into_directives(self) -> Vec<Directive> {
        self.directives
    }

    /// Get a reference to the parsed directives.
    pub fn directives(&self) -> &[Directive] {
        &self.directives
    }

    /// Parse a directive starting from the directive name.
    fn parse_directive(&mut self, name: &str, lexer: &mut Lexer) -> Result<Directive> {
        match name.to_ascii_lowercase().as_str() {
            "secrule" => self.parse_secrule(lexer),
            "secaction" => self.parse_secaction(lexer),
            "secmarker" => self.parse_secmarker(lexer),
            "secruleengine" => self.parse_secruleengine(lexer),
            "secdefaultaction" => self.parse_secdefaultaction(lexer),
            "secruleremovebyid" => self.parse_secruleremovebyid(lexer),
            "secruleremovebytag" | "secruleremovebymsg" => {
                let value = lexer.remaining_argument();
                if value.is_empty() {
                    return Err(Error::parse(
                        format!("{name} requires a value"),
                        self.location.to_string(),
                    ));
                }
                Ok(if name.eq_ignore_ascii_case("SecRuleRemoveByTag") {
                    Directive::SecRuleRemoveByTag(value)
                } else {
                    Directive::SecRuleRemoveByMsg(value)
                })
            }
            "secruleupdatetargetbyid" => self.parse_secruleupdatetargetbyid(lexer),
            "secruleupdatetargetbytag" => Ok(self
                .parse_update_target_by_metadata(lexer, "SecRuleUpdateTargetByTag")?
                .map_or_else(
                    || Directive::Unknown(name.to_string()),
                    Directive::SecRuleUpdateTargetByTag,
                )),
            "secruleupdatetargetbymsg" => Ok(self
                .parse_update_target_by_metadata(lexer, "SecRuleUpdateTargetByMsg")?
                .map_or_else(
                    || Directive::Unknown(name.to_string()),
                    Directive::SecRuleUpdateTargetByMsg,
                )),
            "secruleupdateactionbyid" => Ok(self
                .parse_update_action_by_id(lexer)?
                .unwrap_or_else(|| Directive::Unknown(name.to_string()))),
            "secrequestbodyaccess" => self.parse_boolean_directive(lexer, "SecRequestBodyAccess"),
            "secresponsebodyaccess" => self.parse_boolean_directive(lexer, "SecResponseBodyAccess"),
            "secrequestbodylimit" => self.parse_body_limit(lexer, Directive::SecRequestBodyLimit),
            "secrequestbodynofileslimit" => {
                self.parse_body_limit(lexer, Directive::SecRequestBodyNoFilesLimit)
            }
            "secargumentslimit" => self.parse_body_limit(lexer, Directive::SecArgumentsLimit),
            "secargumentseparator" => {
                // As v3.0.19 reads it: the rest of the line, blanks and a CR
                // after it dropped, and quotes around it; one character
                // left, or the load fails (so `; # comment` is refused
                // rather than read as `;`).
                match lexer.remaining_argument().as_bytes() {
                    [separator] => Ok(Directive::SecArgumentSeparator(*separator)),
                    _ => Err(Error::parse(
                        "Argument separator should be set to a single character.",
                        self.location.to_string(),
                    )),
                }
            }
            "secrequestbodyjsondepthlimit" => {
                self.parse_body_limit(lexer, Directive::SecRequestBodyJsonDepthLimit)
            }
            "secresponsebodyjsondepthlimit" => {
                self.parse_body_limit(lexer, Directive::SecResponseBodyJsonDepthLimit)
            }
            "secresponsebodylimit" => self.parse_body_limit(lexer, Directive::SecResponseBodyLimit),
            "secrequestbodylimitaction" => {
                self.parse_limit_action(lexer, Directive::SecRequestBodyLimitAction)
            }
            "secresponsebodylimitaction" => {
                self.parse_limit_action(lexer, Directive::SecResponseBodyLimitAction)
            }
            "secresponsebodymimetype" => {
                let mut types = Vec::new();
                while self.peek_more_arguments(lexer) {
                    types.extend(
                        self.expect_argument(lexer, "SecResponseBodyMimeType")?
                            .split_whitespace()
                            .map(str::to_owned),
                    );
                }
                if types.is_empty() {
                    return Err(Error::parse(
                        "expected a response MIME type",
                        self.location.to_string(),
                    ));
                }
                Ok(Directive::SecResponseBodyMimeType(types))
            }
            "secresponsebodymimetypesclear" => {
                if self.peek_more_arguments(lexer) {
                    return Err(Error::parse(
                        "SecResponseBodyMimeTypesClear takes no arguments",
                        self.location.to_string(),
                    ));
                }
                Ok(Directive::SecResponseBodyMimeTypesClear)
            }
            "secjsonargnames" => {
                let value = self.expect_argument(lexer, "SecJsonArgNames")?;
                match value.to_ascii_lowercase().as_str() {
                    "v3" => Ok(Directive::SecJsonArgNames(false)),
                    "v2" => Ok(Directive::SecJsonArgNames(true)),
                    _ => Err(Error::parse(
                        format!("invalid SecJsonArgNames value: {value} (expected V3 or V2)"),
                        self.location.to_string(),
                    )),
                }
            }
            "secrequestbodyvariable" => {
                let value = self.expect_argument(lexer, "SecRequestBodyVariable")?;
                match value.to_ascii_lowercase().as_str() {
                    "always" => Ok(Directive::SecRequestBodyVariable(true)),
                    "processor" => Ok(Directive::SecRequestBodyVariable(false)),
                    _ => Err(Error::parse(
                        format!("invalid SecRequestBodyVariable value: {value} (expected Always or Processor)"),
                        self.location.to_string(),
                    )),
                }
            }
            "secrequestbodyunknownargs" => {
                let value = self.expect_argument(lexer, "SecRequestBodyUnknownArgs")?;
                match value.to_ascii_lowercase().as_str() {
                    "on" => Ok(Directive::SecRequestBodyUnknownArgs(true)),
                    "off" => Ok(Directive::SecRequestBodyUnknownArgs(false)),
                    _ => Err(Error::parse(
                        format!(
                            "invalid SecRequestBodyUnknownArgs value: {value} (expected On or Off)"
                        ),
                        self.location.to_string(),
                    )),
                }
            }
            "secparsexmlintoargs" => {
                let value = self.expect_argument(lexer, "SecParseXmlIntoArgs")?;
                let mode = XmlArgsMode::parse(&value).ok_or_else(|| {
                    Error::parse(
                        format!("invalid SecParseXmlIntoArgs value: {value} (expected On, Off or OnlyArgs)"),
                        self.location.to_string(),
                    )
                })?;
                Ok(Directive::SecParseXmlIntoArgs(mode))
            }
            "include" => self.parse_include(lexer),
            "secunicodemapfile" => Ok(Directive::SecUnicodeMapFile(
                self.parse_unicode_map_file(lexer)?,
            )),
            // Recognized engine-config/metadata directives that have no effect on
            // rule evaluation — skip quietly rather than warning.
            "seccomponentsignature" => self.parse_component_signature(lexer),
            "seccollectiontimeout" => {
                let value = lexer.remaining_argument();
                value
                    .parse::<u64>()
                    .map(Directive::SecCollectionTimeout)
                    .map_err(|_| {
                        Error::parse(
                            format!(
                                "SecCollectionTimeout takes a number of seconds, not '{value}'"
                            ),
                            self.location.to_string(),
                        )
                    })
            }
            "secauditengine"
            | "secauditlog"
            | "secauditlog2"
            | "secauditlogparts"
            | "secauditlogtype"
            | "secauditlogformat"
            | "secauditlogstoragedir"
            | "secauditlogrelevantstatus"
            | "secauditlogdirmode"
            | "secauditlogfilemode"
            | "secauditlogprefix" => self.parse_audit_directive(name, lexer),
            "secpcrematchlimit" => {
                let value = lexer.remaining_argument();
                value
                    .parse::<u64>()
                    .map(Directive::SecPcreMatchLimit)
                    .map_err(|_| {
                        Error::parse(
                            format!("SecPcreMatchLimit takes a number, not '{value}'"),
                            self.location.to_string(),
                        )
                    })
            }
            // PCRE's recursion limit: the backtracking matcher keeps its
            // points on the heap, bounded by its own stack limit.
            "secpcrematchlimitrecursion" => {
                let value = lexer.remaining_argument();
                value
                    .parse::<u64>()
                    .map(|_| Directive::Unknown(name.to_string()))
                    .map_err(|_| {
                        Error::parse(
                            format!("SecPcreMatchLimitRecursion takes a number, not '{value}'"),
                            self.location.to_string(),
                        )
                    })
            }
            "secwebappid" => Ok(Directive::SecWebAppId(lexer.remaining_argument())),
            "secuploaddir" => Ok(Directive::SecUploadDir(PathBuf::from(
                lexer.remaining_argument(),
            ))),
            "secuploadkeepfiles" => {
                use crate::variables::uploads::KeepFiles;
                let value = lexer.remaining_argument();
                Ok(Directive::SecUploadKeepFiles(
                    match value.to_ascii_lowercase().as_str() {
                        "on" => KeepFiles::On,
                        "off" => KeepFiles::Off,
                        "relevantonly" => KeepFiles::RelevantOnly,
                        _ => {
                            return Err(Error::parse(
                                format!(
                                "SecUploadKeepFiles takes On, Off or RelevantOnly, not '{value}'"
                            ),
                                self.location.to_string(),
                            ))
                        }
                    },
                ))
            }
            "sectmpsaveuploadedfiles" => {
                let value = lexer.remaining_argument();
                match value.to_ascii_lowercase().as_str() {
                    "on" => Ok(Directive::SecTmpSaveUploadedFiles(true)),
                    "off" => Ok(Directive::SecTmpSaveUploadedFiles(false)),
                    _ => Err(Error::parse(
                        format!("SecTmpSaveUploadedFiles takes On or Off, not '{value}'"),
                        self.location.to_string(),
                    )),
                }
            }
            "secuploadfilelimit" => {
                let value = lexer.remaining_argument();
                value
                    .parse::<usize>()
                    .map(Directive::SecUploadFileLimit)
                    .map_err(|_| {
                        Error::parse(
                            format!(
                                "Failed to parse SecUploadFileLimit: '{value}' is not a number"
                            ),
                            self.location.to_string(),
                        )
                    })
            }
            // v3: an octal number (leading zeroes ignored), at most 07777.
            "secuploadfilemode" => {
                let value = lexer.remaining_argument();
                u32::from_str_radix(&value, 8)
                    .ok()
                    .filter(|mode| *mode <= 0o7777 && !value.is_empty())
                    .map(Directive::SecUploadFileMode)
                    .ok_or_else(|| {
                        Error::parse(
                            "Failed to parse SecUploadFileMode: Invalid octal number",
                            self.location.to_string(),
                        )
                    })
            }
            "sechttpblkey" => Ok(Directive::SecHttpBlKey(lexer.remaining_argument())),
            "secgeolookupdb" => {
                let file = lexer.remaining_argument();
                Ok(Directive::SecGeoLookupDb(self.data_file(Path::new(&file))?))
            }
            "secignorerulecompilationerrors" => {
                let value = lexer.remaining_argument();
                self.ignore_rule_errors = match value.to_ascii_lowercase().as_str() {
                    "on" => true,
                    "off" => false,
                    _ => {
                        return Err(Error::parse(
                            format!(
                                "SecIgnoreRuleCompilationErrors takes On or Off, not '{value}'"
                            ),
                            self.location.to_string(),
                        ))
                    }
                };
                if self.ignore_rule_errors {
                    tracing::warn!(
                        location = %self.location,
                        "SecIgnoreRuleCompilationErrors On: a rule that does not load is left \
                         out, and protects nothing"
                    );
                }
                Ok(Directive::SecIgnoreRuleCompilationErrors(
                    self.ignore_rule_errors,
                ))
            }
            "secdataset" => {
                let Some((name, entries)) = lexer.dataset_argument() else {
                    return Err(Error::parse(
                        "SecDataset: backticks left open",
                        self.location.to_string(),
                    ));
                };
                if name.is_empty() {
                    return Err(Error::parse(
                        "SecDataset expects a name and a list: SecDataset <name> `...`",
                        self.location.to_string(),
                    ));
                }
                if self.datasets.contains_key(&name) {
                    tracing::warn!(dataset = %name, location = %self.location, "dataset redefined");
                }
                self.datasets.insert(name.clone(), entries.clone());
                Ok(Directive::SecDataset { name, entries })
            }
            _ => {
                if let Some(host) = &self.host {
                    host.unknown_directive(name, &lexer.remaining_argument(), &self.location)?;
                    return Ok(Directive::Unknown(name.to_string()));
                }
                // Skip unknown directives with a warning
                tracing::warn!(
                    directive = name,
                    location = %self.location,
                    "unknown directive, skipping"
                );
                self.skip_to_end_of_line(lexer);
                Ok(Directive::Unknown(name.to_string()))
            }
        }
    }

    /// An audit log directive (crate::engine::audit), as v3's parser takes
    /// it: an unknown engine state, type or format, or a mode that is not
    /// octal, is an error.
    fn parse_audit_directive(&mut self, name: &str, lexer: &mut Lexer) -> Result<Directive> {
        use crate::engine::audit::{AuditLogFormat, AuditLogType};
        use crate::engine::control::AuditEngineMode;
        let lower = name.to_ascii_lowercase();
        let value = self.expect_argument(lexer, name)?;
        self.skip_to_end_of_line(lexer);
        let bad = |this: &Self| {
            Err(Error::parse(
                format!("{name}: invalid value '{value}'"),
                this.location.to_string(),
            ))
        };
        let mode = |value: &str| -> Option<Option<u32>> {
            if value.eq_ignore_ascii_case("default") {
                return Some(None);
            }
            u32::from_str_radix(value, 8)
                .ok()
                .filter(|m| *m <= 0o7777)
                .map(Some)
        };
        let directive = match lower.as_str() {
            "secauditengine" => AuditDirective::Engine(match value.to_ascii_lowercase().as_str() {
                "on" => AuditEngineMode::On,
                "off" => AuditEngineMode::Off,
                "relevantonly" => AuditEngineMode::RelevantOnly,
                _ => return bad(self),
            }),
            "secauditlog" => AuditDirective::Log(PathBuf::from(value)),
            "secauditlog2" => AuditDirective::Log2(PathBuf::from(value)),
            "secauditlogparts" => {
                if value.is_empty()
                    || !value
                        .chars()
                        .all(|c| crate::engine::audit::part_bit(c).is_some())
                {
                    return bad(self);
                }
                AuditDirective::Parts(value.to_ascii_uppercase())
            }
            "secauditlogtype" => AuditDirective::Type(match value.to_ascii_lowercase().as_str() {
                "serial" => AuditLogType::Serial,
                "concurrent" | "parallel" => AuditLogType::Concurrent,
                "https" => {
                    return Err(Error::parse(
                        "SecAuditLogType HTTPS is not supported",
                        self.location.to_string(),
                    ))
                }
                _ => return bad(self),
            }),
            "secauditlogformat" => {
                AuditDirective::Format(match value.to_ascii_lowercase().as_str() {
                    "json" => AuditLogFormat::Json,
                    "native" => AuditLogFormat::Native,
                    _ => return bad(self),
                })
            }
            "secauditlogstoragedir" => AuditDirective::StorageDir(PathBuf::from(value)),
            "secauditlogrelevantstatus" => AuditDirective::RelevantStatus(value),
            "secauditlogdirmode" => match mode(&value) {
                Some(m) => AuditDirective::DirMode(m),
                None => return bad(self),
            },
            "secauditlogfilemode" => match mode(&value) {
                Some(m) => AuditDirective::FileMode(m),
                None => return bad(self),
            },
            _ => AuditDirective::Prefix(value),
        };
        Ok(Directive::Audit(directive))
    }

    /// Parse `SecComponentSignature "<name>"`. v3's parser takes exactly one
    /// value (`CONFIG_COMPONENT_SIG` in `src/parser/seclang-scanner.ll`) and
    /// rejects anything else; such a line is skipped with a warning instead,
    /// as it was before the directive was kept.
    fn parse_component_signature(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let name = if self.peek_more_arguments(lexer) {
            Some(self.expect_argument(lexer, "SecComponentSignature")?)
        } else {
            None
        };
        match name {
            Some(name) if !self.peek_more_arguments(lexer) => {
                self.skip_to_end_of_line(lexer);
                Ok(Directive::SecComponentSignature(name))
            }
            _ => {
                tracing::warn!(
                    location = %self.location,
                    "SecComponentSignature takes one value, skipping"
                );
                self.skip_to_end_of_line(lexer);
                Ok(Directive::Unknown("SecComponentSignature".to_string()))
            }
        }
    }

    /// Parse a SecRule directive.
    fn parse_secrule(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        // Parse variables
        let variables_str = self.expect_argument_with_mode(
            lexer,
            "SecRule variables",
            lexer::WordQuoteMode::Variable,
        )?;
        let variables = variable::parse_variables(&variables_str)?;

        // Parse operator
        let operator_str = self.expect_quoted_argument(lexer, "SecRule operator")?;
        let mut operator = operator::parse_operator(&operator_str)?;
        self.resolve_operator_file_path(&mut operator)?;

        // Parse actions (optional). With none of its own, a rule still
        // inherits the defaults for the phase it lands in.
        let own = if self.peek_quoted(lexer) {
            let actions_str = self.expect_quoted_argument(lexer, "SecRule actions")?;
            action::parse_actions(&actions_str)?
        } else if self.peek_more_arguments(lexer) {
            // v3 reads one action left unquoted (`... "@rx x" chain`, as CRS
            // 3.0's Drupal exclusions write), but not a list of them.
            let action = self.expect_argument(lexer, "SecRule actions")?;
            if action.contains(',') {
                return Err(Error::parse(
                    "SecRule's actions are a list here: quote them",
                    self.location.to_string(),
                ));
            }
            action::parse_actions(&action)?
        } else {
            Vec::new()
        };
        // Anything after the actions on the line (an operator left unquoted)
        // is not a rule v3 reads either.
        if self.peek_more_arguments(lexer) {
            return Err(Error::parse(
                "SecRule takes variables, an operator and actions, each quoted where it \
                 holds blanks; there is more on the line",
                self.location.to_string(),
            ));
        }
        let own_phase = phase_of(&own);
        if !self.dropping_chain
            && self
                .open_chain_phase
                .is_some_and(|cp| own_phase.is_some_and(|p| p != cp))
        {
            self.open_chain_phase = None;
        }
        let phase = self
            .open_chain_phase
            .take()
            .or(own_phase)
            .unwrap_or(DEFAULT_PHASE);
        if own
            .iter()
            .any(|a| matches!(a, Action::Flow(FlowAction::Chain)))
        {
            self.open_chain_phase = Some(phase);
        }
        let actions = self.merge_default_actions(own, phase);

        Ok(Directive::SecRule(SecRule {
            variables,
            operator,
            actions,
            location: self.location.clone(),
        }))
    }

    /// Resolve a relative data-file argument (`@pmFromFile`/`@ipMatchFromFile`)
    /// against the directory of the file currently being parsed, matching how
    /// ModSecurity/CRS reference their `.data` files.
    fn resolve_operator_file_path(&self, operator: &mut OperatorSpec) -> Result<()> {
        // A dataset operator's operand names a `SecDataset` defined before
        // it; it becomes the list's entries, a line each.
        if matches!(
            operator.name,
            OperatorName::PmFromDataset | OperatorName::IpMatchFromDataset
        ) {
            let name = operator.argument.trim();
            let entries = self.datasets.get(name).filter(|entries| {
                operator.name == OperatorName::PmFromDataset || !entries.is_empty()
            });
            let Some(entries) = entries else {
                return Err(Error::parse(
                    format!("dataset \"{name}\" not found"),
                    self.location.to_string(),
                ));
            };
            operator.argument = entries.join("\n");
            return Ok(());
        }
        if !matches!(
            operator.name,
            OperatorName::PmFromFile
                | OperatorName::Pmf
                | OperatorName::IpMatchFromFile
                | OperatorName::IpMatchF
                | OperatorName::InspectFile
                | OperatorName::ValidateSchema
                | OperatorName::ValidateDtd
                | OperatorName::FuzzyHash
        ) {
            return Ok(());
        }
        // `<file> <threshold>`: the file is resolved, the threshold kept.
        if operator.name == OperatorName::FuzzyHash {
            if let Some(blank) = operator.argument.trim().rfind(' ') {
                let argument = operator.argument.trim().to_owned();
                let file = self.data_file(Path::new(argument[..blank].trim()))?;
                operator.argument = format!("{}{}", file.display(), &argument[blank..]);
            }
            return Ok(());
        }
        operator.argument = self
            .data_file(Path::new(&operator.argument))?
            .to_string_lossy()
            .into_owned();
        Ok(())
    }

    /// The data file an operand of the file being parsed names: the host's
    /// answer, or the operand beside that file when it exists there.
    fn data_file(&self, operand: &Path) -> Result<PathBuf> {
        let declaring_file = self.location.file.as_deref();
        match &self.host {
            Some(host) => host.data_file(declaring_file, operand),
            None => Ok(resolve_data_file(declaring_file, operand)),
        }
    }

    /// Parse a `SecUnicodeMapFile <file> <code page>` directive, as v3's
    /// `seclang-parser.yy` does: the code page is the last word, and the
    /// words before it are the file, resolved as a `@pmFromFile` file is.
    /// A directive without a numeric code page is an error, as in v3.
    fn parse_unicode_map_file(&mut self, lexer: &mut Lexer) -> Result<UnicodeMapFile> {
        let argument = lexer.remaining_argument();
        // v3's scanner takes digits only for the code page
        let parsed = argument
            .rsplit_once([' ', '\t'])
            .filter(|(file, code_page)| {
                !file.trim_end().is_empty()
                    && !code_page.is_empty()
                    && code_page.bytes().all(|b| b.is_ascii_digit())
            })
            .and_then(|(file, code_page)| Some((file.trim_end(), code_page.parse::<f64>().ok()?)));
        let Some((file, code_page)) = parsed else {
            return Err(Error::parse(
                format!("SecUnicodeMapFile expects a map file and a numeric code page, not '{argument}'"),
                self.location.to_string(),
            ));
        };
        Ok(UnicodeMapFile {
            path: self.data_file(Path::new(file))?,
            code_page,
            location: self.location.clone(),
        })
    }

    /// Parse a SecAction directive.
    fn parse_secaction(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let actions_str = self.expect_quoted_argument(lexer, "SecAction")?;
        let actions = action::parse_actions(&actions_str)?;

        Ok(Directive::SecAction(SecAction {
            actions,
            location: self.location.clone(),
        }))
    }

    /// Parse a SecMarker directive.
    fn parse_secmarker(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let name = self.expect_argument(lexer, "SecMarker name")?;
        Ok(Directive::SecMarker(SecMarker { name }))
    }

    /// Parse a SecRuleEngine directive.
    fn parse_secruleengine(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let mode_str = self.expect_argument(lexer, "SecRuleEngine mode")?;
        let mode = match mode_str.to_ascii_lowercase().as_str() {
            "on" => RuleEngineMode::On,
            "off" => RuleEngineMode::Off,
            "detectiononly" => RuleEngineMode::DetectionOnly,
            _ => {
                return Err(Error::parse(
                    format!("invalid SecRuleEngine mode: {}", mode_str),
                    self.location.to_string(),
                ));
            }
        };
        Ok(Directive::SecRuleEngine(mode))
    }

    /// Parse a SecDefaultAction directive.
    fn parse_secdefaultaction(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let actions_str = self.expect_quoted_argument(lexer, "SecDefaultAction")?;
        let actions = action::parse_actions(&actions_str)?;
        self.check_default_actions(&actions_str, &actions)?;
        self.default_actions
            .insert(phase_of(&actions).unwrap_or(DEFAULT_PHASE), actions.clone());
        Ok(Directive::SecDefaultAction(actions))
    }

    /// The errors v3 reports for a `SecDefaultAction` (`seclang-parser.yy`):
    /// an action that configures one rule (`id`, `rev`, `ver`, `maturity`,
    /// `accuracy`, `chain`) or `t:none` in it, no disruptive action other
    /// than `block`, or a second one for a phase.
    fn check_default_actions(&self, text: &str, actions: &[Action]) -> Result<()> {
        let error = |message: String| Err(Error::parse(message, self.location.to_string()));
        let mut disruptive = false;
        for a in actions {
            let unsuitable = match a {
                Action::Metadata(MetadataAction::Id(_)) => "id",
                Action::Metadata(MetadataAction::Rev(_)) => "rev",
                Action::Metadata(MetadataAction::Ver(_)) => "ver",
                Action::Metadata(MetadataAction::Maturity(_)) => "maturity",
                Action::Metadata(MetadataAction::Accuracy(_)) => "accuracy",
                Action::Flow(FlowAction::Chain) => "chain",
                Action::Transformation(t) if t.eq_ignore_ascii_case("none") => {
                    return error(
                        "The transformation none is not suitable to be part of the SecDefaultActions"
                            .into(),
                    );
                }
                Action::Disruptive(d) => {
                    disruptive |= *d != DisruptiveAction::Block;
                    continue;
                }
                _ => continue,
            };
            return error(format!(
                "The action '{unsuitable}' is not suitable to be part of the SecDefaultActions"
            ));
        }
        // `proxy` and `pause` are disruptive in v3 but parse to no action.
        disruptive |= text.split(',').any(|item| {
            let name = item.split(':').next().unwrap_or("").trim();
            name.eq_ignore_ascii_case("proxy") || name.eq_ignore_ascii_case("pause")
        });
        if !disruptive {
            return error("SecDefaultAction must specify a disruptive action.".into());
        }
        let phase = phase_of(actions).unwrap_or(DEFAULT_PHASE);
        if self.default_actions.contains_key(&phase) {
            return error(format!(
                "SecDefaultActions can only be placed once per phase and configuration context. Phase {phase} was informed already."
            ));
        }
        Ok(())
    }

    /// Parse a SecRuleRemoveById directive.
    ///
    /// ModSecurity allows multiple IDs and ID ranges in a single directive,
    /// e.g. `SecRuleRemoveById 1 2 "9000-9010"`. IDs may appear as several
    /// arguments and/or space-separated inside one (quoted) argument.
    fn parse_secruleremovebyid(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let mut ids = Vec::new();
        loop {
            let arg = self.expect_argument(lexer, "SecRuleRemoveById")?;
            ids.extend(self.parse_id_selectors(&arg, "SecRuleRemoveById")?);
            if !self.peek_more_arguments(lexer) {
                break;
            }
        }
        Ok(Directive::SecRuleRemoveById(ids))
    }

    /// Parse a SecRuleUpdateTargetById directive.
    ///
    /// Syntax: `SecRuleUpdateTargetById ID TARGET1[|TARGET2|...] [REPLACED_TARGET]`
    /// where ID is a rule ID or ID range (space-separated lists accepted when
    /// quoted), targets may be `!`-prefixed exclusions, and the optional third
    /// argument names an existing target to replace.
    fn parse_secruleupdatetargetbyid(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        const DIRECTIVE: &str = "SecRuleUpdateTargetById";
        let ids_str = self.expect_argument(lexer, "SecRuleUpdateTargetById id")?;
        let mut ids = self.parse_id_selectors(&ids_str, DIRECTIVE)?;
        // More ids and ranges may follow as arguments of their own
        // (`13-15 16 18`, as Coraza reads them), then the targets.
        let targets_str = loop {
            let argument = self.expect_argument_with_mode(
                lexer,
                "SecRuleUpdateTargetById targets",
                lexer::WordQuoteMode::Variable,
            )?;
            let is_ids = !argument.trim().is_empty()
                && argument
                    .split_whitespace()
                    .all(|t| update_selector(t).is_some_and(|(_, exact)| exact));
            if is_ids && self.peek_more_arguments(lexer) {
                ids.extend(self.parse_id_selectors(&argument, DIRECTIVE)?);
            } else {
                break argument;
            }
        };
        let (additions, exclusions) = variable::parse_update_targets(&targets_str)?;
        if additions.is_empty() && exclusions.is_empty() {
            return Err(Error::parse(
                format!("{DIRECTIVE} requires at least one target"),
                self.location.to_string(),
            ));
        }

        let replaced = if self.peek_more_arguments(lexer) {
            Some(self.expect_argument_with_mode(
                lexer,
                "SecRuleUpdateTargetById replaced target",
                lexer::WordQuoteMode::Variable,
            )?)
        } else {
            None
        };

        Ok(Directive::SecRuleUpdateTargetById(UpdateTargetById {
            ids,
            additions,
            exclusions,
            replaced,
            location: self.location.clone(),
        }))
    }

    /// Parse a SecRuleUpdateActionById directive: `SecRuleUpdateActionById
    /// ID... ACTIONS`, every id and range (`100-200`) listed, as Coraza reads
    /// them. ModSecurity v3 reads one id with `std::stod`
    /// (`seclang-parser.yy:1541-1566`), which stops at the first character
    /// that cannot continue the number: a range naming its first rule only
    /// would leave the others unchanged, so ranges are read whole; `100:1`
    /// is read as rule 100, as v3 reads it, with a warning. What v3 rejects
    /// (no number, no actions, an action it does not know) is skipped with a
    /// warning, returning `None`.
    fn parse_update_action_by_id(&mut self, lexer: &mut Lexer) -> Result<Option<Directive>> {
        const DIRECTIVE: &str = "SecRuleUpdateActionById";
        // The ids and ranges, then the actions: the last argument. Every
        // argument after the first is read as an action list; one followed
        // by another is a selector after all (ids have no quotes to read).
        let mut selectors = Vec::new();
        let mut actions = None;
        if self.peek_more_arguments(lexer) {
            selectors.push(self.expect_argument(lexer, "SecRuleUpdateActionById id")?);
        }
        while self.peek_more_arguments(lexer) {
            let argument = self.expect_argument_with_mode(
                lexer,
                "SecRuleUpdateActionById actions",
                lexer::WordQuoteMode::ActionList,
            )?;
            if self.peek_more_arguments(lexer) {
                selectors.push(argument);
            } else {
                actions = Some(argument);
            }
        }
        self.skip_to_end_of_line(lexer);

        let mut ids = Vec::new();
        for token in selectors.iter().flat_map(|s| s.split_whitespace()) {
            match update_selector(token) {
                Some((selector, exact)) => {
                    if !exact {
                        tracing::warn!(
                            directive = DIRECTIVE,
                            id = %token,
                            location = %self.location,
                            "`{token}` is read as its leading rule id, as ModSecurity v3 \
                             reads it"
                        );
                    }
                    ids.push(selector);
                }
                None => {
                    tracing::warn!(
                        directive = DIRECTIVE,
                        id = %token,
                        location = %self.location,
                        "not a rule id; the directive was skipped"
                    );
                    return Ok(None);
                }
            }
        }
        if ids.is_empty() {
            tracing::warn!(
                directive = DIRECTIVE,
                location = %self.location,
                "no rule id; the directive was skipped"
            );
            return Ok(None);
        }
        let actions = match actions.as_deref().map(action::parse_actions) {
            Some(Ok(actions)) if !actions.is_empty() => actions,
            Some(Err(error)) => {
                tracing::warn!(
                    directive = DIRECTIVE,
                    location = %self.location,
                    %error,
                    "invalid action list; the directive was skipped"
                );
                return Ok(None);
            }
            _ => {
                tracing::warn!(
                    directive = DIRECTIVE,
                    location = %self.location,
                    "no actions given; the directive was skipped"
                );
                return Ok(None);
            }
        };
        Ok(Some(Directive::SecRuleUpdateActionById { ids, actions }))
    }

    /// Parse a SecRuleUpdateTargetByTag or SecRuleUpdateTargetByMsg directive.
    ///
    /// Syntax: `SecRuleUpdateTargetByTag TAG TARGET1[|TARGET2|...]` or
    /// `SecRuleUpdateTargetByMsg MSG TARGET1[|TARGET2|...]`, with the
    /// targets of `SecRuleUpdateTargetById`. ModSecurity v3 has no replaced
    /// target here (`seclang-parser.yy`), so a directive naming one is
    /// reported and skipped (`None`) rather than half applied.
    fn parse_update_target_by_metadata(
        &mut self,
        lexer: &mut Lexer,
        directive: &str,
    ) -> Result<Option<UpdateTargetByMetadata>> {
        let value = self.expect_argument(lexer, &format!("{directive} selector"))?;
        if value.is_empty() {
            return Err(Error::parse(
                format!("{directive} requires a value"),
                self.location.to_string(),
            ));
        }
        let (additions, exclusions) = self.parse_target_list(lexer, directive)?;
        if self.peek_more_arguments(lexer) {
            let replaced = self.expect_argument(lexer, &format!("{directive} argument"))?;
            tracing::warn!(
                directive,
                selector = %value,
                replaced = %replaced,
                location = %self.location,
                "ModSecurity v3 takes one list of targets here and no target to \
                 replace; the directive was skipped"
            );
            self.skip_to_end_of_line(lexer);
            return Ok(None);
        }
        Ok(Some(UpdateTargetByMetadata {
            value,
            additions,
            exclusions,
            location: self.location.clone(),
        }))
    }

    /// Parse the target list of a target update directive: additions, and
    /// exclusions written with `!`. At least one target is required.
    fn parse_target_list(
        &mut self,
        lexer: &mut Lexer,
        directive: &str,
    ) -> Result<(Vec<VariableSpec>, Vec<String>)> {
        let targets_str = self.expect_argument_with_mode(
            lexer,
            &format!("{directive} targets"),
            lexer::WordQuoteMode::Variable,
        )?;
        let (additions, exclusions) = variable::parse_update_targets(&targets_str)?;
        if additions.is_empty() && exclusions.is_empty() {
            return Err(Error::parse(
                format!("{directive} requires at least one target"),
                self.location.to_string(),
            ));
        }
        Ok((additions, exclusions))
    }

    /// Parse a whitespace-separated list of rule IDs and inclusive ID ranges
    /// (`942100` or `942100-942199`).
    fn parse_id_selectors(&self, input: &str, context: &str) -> Result<Vec<RuleIdSelector>> {
        let mut selectors = Vec::new();
        for token in input.split_whitespace() {
            let selector = if let Some((start, end)) = token.split_once('-') {
                let start: u64 = start.trim().parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id range '{token}'"),
                        self.location.to_string(),
                    )
                })?;
                let end: u64 = end.trim().parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id range '{token}'"),
                        self.location.to_string(),
                    )
                })?;
                if start > end {
                    return Err(Error::parse(
                        format!("{context}: invalid rule id range '{token}' (start > end)"),
                        self.location.to_string(),
                    ));
                }
                RuleIdSelector::Range(start, end)
            } else {
                RuleIdSelector::Single(token.parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id '{token}'"),
                        self.location.to_string(),
                    )
                })?)
            };
            selectors.push(selector);
        }
        if selectors.is_empty() {
            return Err(Error::parse(
                format!("{context}: expected at least one rule id"),
                self.location.to_string(),
            ));
        }
        Ok(selectors)
    }

    /// Check whether more arguments follow on the current logical line.
    fn peek_more_arguments(&self, lexer: &mut Lexer) -> bool {
        lexer.skip_whitespace();
        lexer
            .peek()
            .is_some_and(|c| c != '\r' && c != '#' && !lexer::is_line_terminator(c))
    }

    fn parse_body_limit(
        &mut self,
        lexer: &mut Lexer,
        directive: fn(usize) -> Directive,
    ) -> Result<Directive> {
        let text = self.expect_argument(lexer, "body limit")?;
        let limit = text.parse::<usize>().map_err(|_| {
            Error::parse(
                "body limit requires a nonnegative byte count",
                self.location.to_string(),
            )
        })?;
        if self.peek_more_arguments(lexer) {
            return Err(Error::parse(
                "body limit takes one argument",
                self.location.to_string(),
            ));
        }
        Ok(directive(limit))
    }

    fn parse_limit_action(
        &mut self,
        lexer: &mut Lexer,
        directive: fn(BodyLimitAction) -> Directive,
    ) -> Result<Directive> {
        let text = self.expect_argument(lexer, "body limit action")?;
        let action = match text.to_ascii_lowercase().as_str() {
            "reject" => BodyLimitAction::Reject,
            "processpartial" => BodyLimitAction::ProcessPartial,
            _ => {
                return Err(Error::parse(
                    "body limit action requires Reject or ProcessPartial",
                    self.location.to_string(),
                ))
            }
        };
        if self.peek_more_arguments(lexer) {
            return Err(Error::parse(
                "body limit action takes one argument",
                self.location.to_string(),
            ));
        }
        Ok(directive(action))
    }

    /// Parse a boolean directive (On/Off).
    fn parse_boolean_directive(&mut self, lexer: &mut Lexer, name: &str) -> Result<Directive> {
        let value_str = self.expect_argument(lexer, name)?;
        let value = match value_str.to_ascii_lowercase().as_str() {
            "on" => true,
            "off" => false,
            _ => {
                return Err(Error::parse(
                    format!("invalid {} value: {} (expected On/Off)", name, value_str),
                    self.location.to_string(),
                ));
            }
        };

        match name {
            "SecRequestBodyAccess" => Ok(Directive::SecRequestBodyAccess(value)),
            "SecResponseBodyAccess" => Ok(Directive::SecResponseBodyAccess(value)),
            _ => Ok(Directive::Unknown(name.to_string())),
        }
    }

    /// Parse an Include directive.
    fn parse_include(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let operand = self.expect_argument(lexer, "Include path")?;
        let (resolved_path, files) = self.resolve_include(&operand)?;
        files
            .iter()
            .try_for_each(|file| self.read_included_file(file))?;
        Ok(Directive::Include(resolved_path))
    }

    /// Resolve an Include operand to the path it names and the files to read.
    ///
    /// Like ModSecurity v3, a relative operand is tried as given (relative to
    /// the working directory) first and beside the including file second.
    fn resolve_include(&self, operand: &str) -> Result<(PathBuf, Vec<PathBuf>)> {
        let given = Path::new(operand);
        let beside = self
            .location
            .file
            .as_deref()
            .and_then(Path::parent)
            .filter(|parent| given.is_relative() && !parent.as_os_str().is_empty());

        if let Some(host) = &self.host {
            let files = host.includes(self.location.file.as_deref(), given)?;
            return Ok((beside.unwrap_or(Path::new("")).join(given), files));
        }

        if !operand.contains(['*', '?', '[']) {
            let resolved = match beside {
                Some(parent) if !given.is_file() => parent.join(given),
                _ => given.to_path_buf(),
            };
            return Ok((resolved.clone(), vec![resolved]));
        }

        let files = glob_files(operand)?;
        match beside {
            Some(parent) if files.is_empty() => {
                // Only the directive's operand is a pattern. The declaring
                // directory may itself have brackets or other glob characters.
                let literal_parent = parent.to_str().ok_or_else(|| {
                    Error::parse(
                        "glob include needs a UTF-8 directory",
                        self.location.to_string(),
                    )
                })?;
                let pattern = Path::new(&wafi_common::glob::escape(literal_parent)).join(given);
                Ok((parent.join(given), glob_files(&pattern.to_string_lossy())?))
            }
            _ => Ok((given.to_path_buf(), files)),
        }
    }

    /// Read one included file, rejecting include cycles and excessive nesting.
    fn read_included_file(&mut self, path: &Path) -> Result<()> {
        if self.include_stack.len() >= MAX_INCLUDE_DEPTH {
            return Err(Error::parse(
                format!("Include directives are nested more than {MAX_INCLUDE_DEPTH} levels deep"),
                self.location.to_string(),
            ));
        }
        let canonical = path.canonicalize().map_err(|source| Error::RuleFileLoad {
            path: path.to_path_buf(),
            source,
        })?;
        if self.include_stack.contains(&canonical) {
            return Err(Error::parse(
                format!(
                    "Include cycle: {} is already being loaded",
                    canonical.display()
                ),
                self.location.to_string(),
            ));
        }

        let including_location = self.location.clone();
        self.include_stack.push(canonical);
        let read = self.read_file(path);
        self.include_stack.pop();
        self.location = including_location;
        read
    }

    /// Expect an unquoted argument using ordinary word single-quote rules.
    fn expect_argument(&mut self, lexer: &mut Lexer, context: &str) -> Result<String> {
        self.expect_argument_with_mode(lexer, context, lexer::WordQuoteMode::None)
    }

    /// Expect an unquoted or quoted argument with explicit single-quote rules.
    fn expect_argument_with_mode(
        &mut self,
        lexer: &mut Lexer,
        context: &str,
        mode: lexer::WordQuoteMode,
    ) -> Result<String> {
        lexer.skip_whitespace();

        match lexer.next_token_with_mode(mode) {
            Some(token) => match token.kind {
                TokenKind::Word(s) | TokenKind::QuotedString(s) => Ok(s),
                _ => Err(Error::parse(
                    format!("expected {} but got {:?}", context, token.kind),
                    self.location.to_string(),
                )),
            },
            None => Err(Error::parse(
                format!("expected {} but got end of input", context),
                self.location.to_string(),
            )),
        }
    }

    /// Expect a quoted argument.
    fn expect_quoted_argument(&mut self, lexer: &mut Lexer, context: &str) -> Result<String> {
        lexer.skip_whitespace();

        match lexer.next_token_with_mode(lexer::WordQuoteMode::None) {
            Some(token) => match token.kind {
                TokenKind::QuotedString(s) => Ok(s),
                _ => Err(Error::parse(
                    format!("expected quoted {} but got {:?}", context, token.kind),
                    self.location.to_string(),
                )),
            },
            None => Err(Error::parse(
                format!("expected quoted {} but got end of input", context),
                self.location.to_string(),
            )),
        }
    }

    /// Check if next token is a quoted string.
    fn peek_quoted(&self, lexer: &mut Lexer) -> bool {
        lexer.skip_whitespace();
        lexer.peek().map(|c| c == '"' || c == '\'').unwrap_or(false)
    }

    /// Skip to end of current line without entering multi-line quoted-string
    /// scanning (so an unmatched quote on a broken rule cannot swallow later
    /// standalone directives).
    fn skip_to_end_of_line(&self, lexer: &mut Lexer) {
        lexer.skip_to_end_of_line();
    }

    /// Merge the default actions of `phase` with rule-specific actions.
    fn merge_default_actions(&self, rule_actions: Vec<Action>, phase: u8) -> Vec<Action> {
        let defaults = self.defaults_for_phase(phase);

        // `block` means "whatever disruptive action the defaults name", so the
        // default's disruptive action has to be captured before the merge below
        // discards it in favour of the rule's own.
        let inherited_disruptive = defaults
            .iter()
            .find(|a| matches!(a, Action::Disruptive(_)))
            .cloned();

        // A rule's actions replace the defaults they supersede (a `nolog`
        // displaces the default `log`), but must not displace each other:
        // `t:a,t:b`, `setvar:x,setvar:y`, `tag:a,tag:b` and `ctl:a,ctl:b` are
        // all meant to apply, in order. Only a single-valued action given
        // twice in one rule (two `msg:`, say) keeps just the last.
        let mut result = defaults.to_vec();
        let mut own: Vec<Action> = Vec::with_capacity(rule_actions.len());
        for action in rule_actions {
            result.retain(|a| !action_supersedes(&action, a));
            own.retain(|a| !action_supersedes(&action, a));
            own.push(action);
        }
        result.extend(own);

        // Resolve `block` against the inherited disruptive action. CRS sets
        // `SecDefaultAction "phase:N,log,auditlog,pass"` and then tags nearly
        // every rule `block`, meaning "score me, and let 949110 decide" -- so
        // treating `block` as a deny of its own turns the anomaly-scoring model
        // into block-on-first-match.
        if let Some(pos) = result
            .iter()
            .position(|a| matches!(a, Action::Disruptive(DisruptiveAction::Block)))
        {
            match inherited_disruptive {
                // A default that is itself `block` says nothing; leave it be.
                Some(Action::Disruptive(DisruptiveAction::Block)) | None => {}
                Some(inherited) => result[pos] = inherited,
            }
        }

        result
    }

    /// Defaults configured for a phase, or none if that phase has no
    /// `SecDefaultAction`.
    fn defaults_for_phase(&self, phase: u8) -> &[Action] {
        self.default_actions
            .get(&phase)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }
}

fn resolve_data_file(declaring_file: Option<&Path>, operand: &Path) -> PathBuf {
    if operand.is_relative() {
        if let Some(parent) = declaring_file.and_then(Path::parent) {
            let joined = parent.join(operand);
            if joined.exists() {
                return joined;
            }
        }
    }
    operand.to_path_buf()
}

/// Expand a glob pattern to the regular files it matches.
///
/// A match that cannot be inspected, such as a dangling symlink, is skipped
/// with a warning so that it does not fail the whole load.
fn glob_files(pattern: &str) -> Result<Vec<PathBuf>> {
    let entries = wafi_common::glob::glob(pattern)
        .map_err(|e| Error::parse(format!("invalid glob pattern: {}", e), pattern))?;

    let mut files = Vec::new();
    for path in entries {
        match path.metadata() {
            Ok(metadata) if metadata.is_file() => files.push(path),
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "skipping unreadable glob match");
            }
        }
    }
    Ok(files)
}

/// Mirror `Lexer::read_quoted_string` unescaping on a raw quoted token body so
/// `actions_declare_chain_lexed` inspects the exact string `parse_actions`
/// receives (avoiding double-unescaping on `msg:\"a\\\"` or `msg:'a\'`).
fn unescape_quoted_like_lexer(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\n') => {
                    while matches!(chars.peek(), Some(' ' | '\t')) {
                        chars.next();
                    }
                }
                Some('\r') => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    while matches!(chars.peek(), Some(' ' | '\t')) {
                        chars.next();
                    }
                }
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('\'') => out.push('\''),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnquotedOperatorArity {
    KnownNoArg,
    KnownWithArg,
    Unknown,
}

/// Classify an unquoted operator token like `@contains`, `@geoLookup`, or
/// `@badop`, delegating directly to `OperatorName::requires_argument` so
/// no-argument operators stay in sync.
fn classify_unquoted_operator(token: &str) -> UnquotedOperatorArity {
    let stripped = token.strip_prefix('!').unwrap_or(token);
    let Some(name) = stripped.strip_prefix('@') else {
        return UnquotedOperatorArity::Unknown;
    };
    match OperatorName::from_str(name) {
        Some(op) if op.requires_argument() => UnquotedOperatorArity::KnownWithArg,
        Some(_) => UnquotedOperatorArity::KnownNoArg,
        None => UnquotedOperatorArity::Unknown,
    }
}

/// Whether a failed `SecRule`'s raw line declares the `chain` action in its
/// actions argument (ignoring words inside `msg:`, operator operands, stray
/// trailing tokens, or `#` comments). `SecAction` directives do not chain.
fn failed_rule_declares_chain(text: &str, is_sec_action: bool, in_chain: bool) -> bool {
    if is_sec_action {
        return false;
    }
    let bytes = text.as_bytes();
    // Each token is `(raw, outer_quote, start_offset, end_offset)`.
    type RawTok = (String, Option<u8>, usize, usize, bool);
    struct TokenizeResult {
        tokens: Vec<RawTok>,
        explicit_broken_quotes: Vec<usize>,
        // `(open_pos, priority_tier)` where higher tiers are tried first:
        // 3 = span contains `@` + (ws or `"`), 2 = odd `"`, 1 = even `"` > 0,
        // 0 = whitespace-only.
        candidate_var_quotes: Vec<(usize, u8)>,
        has_unterminated_quote: bool,
        skipped_stray_backslash: bool,
    }
    let tokenize_rule = |disabled_var_quotes: &std::collections::HashSet<usize>,
                         extra_disabled: Option<usize>|
     -> TokenizeResult {
        let mut i = 0;
        let mut tokens: Vec<RawTok> = Vec::new();
        let mut explicit_broken_quotes: Vec<usize> = Vec::new();
        let mut candidate_var_quotes: Vec<(usize, u8)> = Vec::new();
        let mut has_unterminated_quote = false;
        let mut skipped_stray_backslash = false;
        while i < bytes.len() {
            // Match `Lexer::skip_whitespace` and stray-backslash handling verbatim:
            // skip any non-line-terminator Unicode whitespace (`' '`, `'\t'`, lone
            // `'\r'` not before a directive, NBSP `U+00A0`, etc.), backslash line
            // continuations, and stray backslashes that do not begin a word.
            while i < bytes.len() {
                let ch = text[i..].chars().next().unwrap();
                if ch == '\r'
                    && bytes.get(i + 1) != Some(&b'\n')
                    && lexer::line_starts_with_directive(&text[i + 1..])
                {
                    break;
                }
                if ch.is_whitespace() && !lexer::is_line_terminator(ch) {
                    i += ch.len_utf8();
                } else if ch == '\\' {
                    if bytes.get(i + 1) == Some(&b'\n') {
                        if lexer::line_starts_with_directive(&text[i + 2..]) {
                            i += 1;
                            break;
                        }
                        i += 2;
                    } else if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                        if lexer::line_starts_with_directive(&text[i + 3..]) {
                            i += 2;
                            break;
                        }
                        i += 3;
                    } else {
                        let run = bytes[i..].iter().take_while(|&&b| b == b'\\').count();
                        let after = &text[i + run..];
                        let starts_word = after
                            .chars()
                            .next()
                            .is_some_and(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '#'));
                        if !starts_word {
                            skipped_stray_backslash = true;
                            i += if run > 1
                                && (after.starts_with('\n') || after.starts_with("\r\n"))
                            {
                                run - 1
                            } else {
                                run
                            };
                        } else {
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
            if i >= bytes.len() {
                break;
            }
            let first = text[i..].chars().next().unwrap();
            if lexer::is_line_terminator(first)
                || first == '#'
                || (first == '\r'
                    && bytes.get(i + 1) != Some(&b'\n')
                    && lexer::line_starts_with_directive(&text[i + 1..]))
            {
                break;
            }
            let tok_start = i;
            if matches!(first, '"' | '\'') {
                let quote = first as u8;
                i += 1;
                let start = i;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        if bytes[i + 1] == b'\n' {
                            if lexer::line_is_standalone_directive_with_ctx(
                                &text[i + 2..],
                                quote as char,
                                tokens.is_empty(),
                            ) {
                                i += 1;
                                break;
                            }
                            i += 2;
                            continue;
                        }
                        if bytes[i + 1] == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
                            if lexer::line_is_standalone_directive_with_ctx(
                                &text[i + 3..],
                                quote as char,
                                tokens.is_empty(),
                            ) {
                                i += 2;
                                break;
                            }
                            i += 3;
                            continue;
                        }
                        let ch = text[i + 1..].chars().next().unwrap();
                        if lexer::is_line_terminator(ch) || ch == '\r' {
                            // Never escape Unicode line terminators or bare `\r`.
                            i += 1;
                            break;
                        }
                        i += 1 + ch.len_utf8();
                        continue;
                    }
                    let ch = text[i..].chars().next().unwrap();
                    if lexer::is_line_terminator(ch)
                        || (ch == '\r'
                            && (bytes.get(i + 1) == Some(&b'\n')
                                || lexer::line_starts_with_directive(&text[i + 1..])))
                    {
                        break;
                    }
                    if bytes[i] == quote {
                        closed = true;
                        break;
                    }
                    i += ch.len_utf8();
                }
                if !closed {
                    has_unterminated_quote = true;
                }
                let raw_end = i;
                if closed {
                    i += 1;
                }
                tokens.push((
                    text[start..raw_end].to_owned(),
                    Some(quote),
                    tok_start,
                    i,
                    closed,
                ));
            } else {
                // Token 0 uses `Variable` mode (with per-quote fallback for
                // broken spans). Subsequent tokens stay in `WordQuoteMode::None`
                // so unquoted operator operands like `@pm union id:'` or
                // `@badop msg:'bad` can never swallow a trailing quoted actions
                // string; unquoted action tails are scanned directly from raw
                // logical-line offsets via `scan_raw_unquoted_actions`.
                let mode = if tokens.is_empty() {
                    lexer::WordQuoteMode::Variable
                } else {
                    lexer::WordQuoteMode::None
                };
                let mut word = String::new();
                let mut item = lexer::WordItemTracker::default();
                let mut paren_depth = 0u32;
                let mut bracket_depth = 0u32;
                let mut regex = false;
                let mut regex_escaped = false;
                let mut regex_cursor = lexer::RegexCloseCursor::new(text, true);
                while i < bytes.len() {
                    let ch = text[i..].chars().next().unwrap();
                    if ch == '\\' {
                        if bytes.get(i + 1) == Some(&b'\n') {
                            if lexer::line_starts_with_directive(&text[i + 2..]) {
                                break;
                            }
                            i += 2;
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                            if lexer::line_starts_with_directive(&text[i + 3..]) {
                                break;
                            }
                            i += 3;
                            continue;
                        }
                    }
                    if ch == '\'' {
                        let open_pos = i;
                        let is_xml = item.is_xml_xpath();
                        let is_disabled = disabled_var_quotes.contains(&open_pos)
                            || extra_disabled == Some(open_pos);
                        let opens_span = !(mode == lexer::WordQuoteMode::Variable
                            && (regex || is_disabled))
                            && item.starts_single_quoted_span(&word, mode);
                        lexer::push_tracked_char(&mut word, &mut item, ch);
                        i += 1;
                        if opens_span {
                            let mut closed = false;
                            let mut dquotes = 0usize;
                            let mut saw_ws = false;
                            let mut saw_at = false;
                            let mut broke_on_cont = false;
                            while i < bytes.len() {
                                let c = text[i..].chars().next().unwrap();
                                if c == '\\'
                                    && (bytes.get(i + 1) == Some(&b'\n')
                                        || (bytes.get(i + 1) == Some(&b'\r')
                                            && bytes.get(i + 2) == Some(&b'\n')))
                                {
                                    broke_on_cont = true;
                                    break;
                                }
                                if lexer::is_line_terminator(c)
                                    || (c == '\r'
                                        && bytes.get(i + 1) != Some(&b'\n')
                                        && lexer::line_starts_with_directive(&text[i + 1..]))
                                {
                                    break;
                                }
                                lexer::push_tracked_char(&mut word, &mut item, c);
                                i += c.len_utf8();
                                if c == '"' {
                                    dquotes += 1;
                                } else if c == '@' {
                                    saw_at = true;
                                } else if c.is_whitespace() {
                                    saw_ws = true;
                                } else if c == '\'' {
                                    closed = true;
                                    break;
                                }
                            }
                            if mode == lexer::WordQuoteMode::Variable {
                                let after = lexer::skip_line_continuations(&text[i..]);
                                let next_ch = after.chars().next();
                                let trailing_non_sep = !is_xml
                                    && next_ch.is_some_and(|c| {
                                        !c.is_whitespace() && !matches!(c, '|' | ',' | '"')
                                    });
                                // Strict XPath 1.0 post-string allowlist: any
                                // other char (e.g. `^`, `@`, `#`, `/`, `\`,
                                // alphanumeric, lone `!`) means the closing `'`
                                // belonged to a following single-quoted token.
                                let xml_misaligned = is_xml
                                    && next_ch.is_some_and(|c| {
                                        !c.is_whitespace()
                                            && !matches!(
                                                c,
                                                ']' | ')'
                                                    | ','
                                                    | '|'
                                                    | '='
                                                    | '<'
                                                    | '>'
                                                    | '+'
                                                    | '-'
                                                    | '*'
                                            )
                                            && !(c == '!' && after.starts_with("!="))
                                    });
                                if !closed || trailing_non_sep || xml_misaligned {
                                    explicit_broken_quotes.push(open_pos);
                                } else if saw_ws || dquotes > 0 {
                                    let tier = if saw_at {
                                        3
                                    } else if dquotes % 2 == 1 {
                                        2
                                    } else if dquotes > 0 {
                                        1
                                    } else {
                                        0
                                    };
                                    candidate_var_quotes.push((open_pos, tier));
                                }
                            }
                            if broke_on_cont {
                                break;
                            }
                        } else if mode == lexer::WordQuoteMode::Variable && regex {
                            regex_escaped = false;
                        }
                        continue;
                    }
                    if ch.is_whitespace() || matches!(ch, '"' | '#') {
                        break;
                    }
                    let prev_len = word.len();
                    lexer::push_tracked_char(&mut word, &mut item, ch);
                    i += ch.len_utf8();
                    match mode {
                        lexer::WordQuoteMode::Variable => {
                            if regex {
                                if regex_escaped {
                                    regex_escaped = false;
                                } else if ch == '\\' {
                                    regex_escaped = true;
                                } else if ch == '/' {
                                    let next =
                                        lexer::skip_line_continuations(&text[i..]).chars().next();
                                    if next.is_none_or(|n| {
                                        n.is_whitespace() || matches!(n, '|' | ',' | '"' | '#')
                                    }) {
                                        regex = false;
                                    }
                                } else if ch == '|' {
                                    regex = false;
                                    item.reset_at(word.len());
                                    paren_depth = 0;
                                    bracket_depth = 0;
                                }
                            } else {
                                match ch {
                                    '/' => {
                                        if !item.is_xml_xpath()
                                            && item.is_collection_colon_at_end(prev_len)
                                            && regex_cursor.closes_cleanly(i)
                                        {
                                            regex = true;
                                            regex_escaped = false;
                                        }
                                    }
                                    '(' => paren_depth = paren_depth.saturating_add(1),
                                    ')' => paren_depth = paren_depth.saturating_sub(1),
                                    '[' => bracket_depth = bracket_depth.saturating_add(1),
                                    ']' => bracket_depth = bracket_depth.saturating_sub(1),
                                    ',' if !(item.is_xml_xpath()
                                        && (paren_depth > 0 || bracket_depth > 0)) =>
                                    {
                                        item.reset_at(word.len());
                                        paren_depth = 0;
                                        bracket_depth = 0;
                                    }
                                    '|' => {
                                        let keep_xml_union = item.is_xml_xpath()
                                            && (paren_depth > 0
                                                || bracket_depth > 0
                                                || !lexer::starts_next_modsec_target(&text[i..]));
                                        if !keep_xml_union {
                                            item.reset_at(word.len());
                                            paren_depth = 0;
                                            bracket_depth = 0;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        lexer::WordQuoteMode::ActionList => {
                            if ch == ',' {
                                item.reset_at(word.len());
                            }
                        }
                        lexer::WordQuoteMode::None => {}
                    }
                }
                tokens.push((word, None, tok_start, i, true));
            }
        }
        TokenizeResult {
            tokens,
            explicit_broken_quotes,
            candidate_var_quotes,
            has_unterminated_quote,
            skipped_stray_backslash,
        }
    };

    let summarize_action_slice =
        |raw: &str, outer_quote: Option<u8>| -> action::RawActionsSummary {
            let lexed = if outer_quote.is_some() {
                std::borrow::Cow::Owned(unescape_quoted_like_lexer(raw))
            } else {
                std::borrow::Cow::Borrowed(raw)
            };
            if let Ok((actions, accepted_count)) = action::parse_actions_counting_accepted(&lexed) {
                let noop_count = accepted_count.saturating_sub(actions.len());
                let has_chain = actions
                    .iter()
                    .any(|a| matches!(a, Action::Flow(FlowAction::Chain)));
                let has_known_non_chain = noop_count > 0
                    || actions
                        .iter()
                        .any(|a| !matches!(a, Action::Flow(FlowAction::Chain)));
                let has_id = actions
                    .iter()
                    .any(|a| matches!(a, Action::Metadata(action::MetadataAction::Id(_))));
                let has_phase = actions
                    .iter()
                    .any(|a| matches!(a, Action::Metadata(action::MetadataAction::Phase(_))));
                let has_disruptive = actions.iter().any(|a| matches!(a, Action::Disruptive(_)));
                return action::RawActionsSummary {
                    has_chain,
                    has_known_non_chain,
                    has_id,
                    has_phase,
                    has_disruptive,
                    item_count: accepted_count,
                };
            }
            // Single-pass outer+inner scan directly on `raw`: never re-scan
            // `lexed` with `outer_quote = None`, which would double-unescape
            // `msg:'a\\'` -> `msg:'a\'` and invert quote parity.
            action::scan_raw_actions(raw, outer_quote)
        };

    fn first_item_is_known_action(raw: &str) -> bool {
        let first = raw.split(',').next().unwrap_or("").trim();
        let name = first.split(':').next().unwrap_or("").trim();
        !name.is_empty() && action::is_known_action_name(name)
    }

    // Whether `slice` (starting at `"` or `'` after horizontal whitespace
    // following `:`) is a standalone trailing quoted action list ending at
    // EOL/comment (e.g. `@pm foo msg: "id:100,phase:2,deny,chain"`), which
    // must NOT be absorbed into the preceding colon-terminated word.
    let starts_standalone_trailing_quoted_actions = |slice: &str, at_first_item: bool| -> bool {
        let b = slice.as_bytes();
        let Some(&q @ (b'"' | b'\'')) = b.first() else {
            return false;
        };
        let mut k = 1usize;
        let mut closed = false;
        while k < b.len() {
            if b[k] == b'\\' && k + 1 < b.len() {
                if b[k + 1] == b'\n' {
                    if lexer::line_is_standalone_directive(&slice[k + 2..], q as char) {
                        break;
                    }
                    k += 2;
                    continue;
                }
                if b[k + 1] == b'\r' && b.get(k + 2) == Some(&b'\n') {
                    if lexer::line_is_standalone_directive(&slice[k + 3..], q as char) {
                        break;
                    }
                    k += 3;
                    continue;
                }
                let ch = slice[k + 1..].chars().next().unwrap();
                if lexer::is_line_terminator(ch) || ch == '\r' {
                    break;
                }
                k += 1 + ch.len_utf8();
                continue;
            }
            let ch = slice[k..].chars().next().unwrap();
            if lexer::is_line_terminator(ch)
                || (ch == '\r'
                    && (b.get(k + 1) == Some(&b'\n')
                        || lexer::line_starts_with_directive(&slice[k + 1..])))
            {
                break;
            }
            if b[k] == q {
                closed = true;
                break;
            }
            k += ch.len_utf8();
        }
        if !closed {
            return false;
        }
        let inner = &slice[1..k];
        let after = lexer::skip_line_continuations(&slice[k + 1..]);
        let trailing = after.trim_start_matches(|c: char| {
            c.is_whitespace() && !lexer::is_line_terminator(c) && c != '\r'
        });
        let ends_cleanly = trailing.is_empty()
            || trailing.starts_with('#')
            || trailing.chars().next().is_some_and(|c| {
                lexer::is_line_terminator(c)
                    || (c == '\r'
                        && (trailing.as_bytes().get(1) == Some(&b'\n')
                            || lexer::line_starts_with_directive(&trailing[1..])))
            });
        if !ends_cleanly {
            return false;
        }
        let s = summarize_action_slice(inner, Some(q));
        let looks_like_actions =
            s.has_known_non_chain || (in_chain && s.has_chain && s.item_count == 1);
        looks_like_actions
            && (at_first_item || s.item_count >= 2 || inner.contains(',') || inner.contains(':'))
    };

    /// Scan an unquoted action list directly from `tail` matching
    /// `action::parse_actions` / `action::scan_raw_actions(..., None)` semantics:
    /// - `\`+LF / `\`+CRLF are stripped as line continuations (stopping before
    ///   standalone directives), while interior apostrophes (`don't`, `don\'t`)
    ///   inside `'...'` stay inside the value when followed by a non-delimiter
    ///   and a later `'` exists.
    /// - `,` always splits actions outside quotes (never suppressed by `(`).
    /// - When `stop_on_arg_gap` is true, stops at unquoted horizontal
    ///   whitespace separating two non-delimiter tokens (or separating `:` / `,`
    ///   from a standalone trailing quoted actions token) and reports
    ///   `reached_eol = false` plus `consumed_bytes` for linear forward jumping.
    struct UnquotedActionScan {
        raw: String,
        closed_quotes: bool,
        bad_quote_close: bool,
        reached_eol: bool,
        stray_quotes: usize,
        consumed_bytes: usize,
        quoted_spans: Vec<(usize, usize)>,
    }

    let text_last_sq = text.rfind('\'');
    let scan_raw_unquoted_actions = |tail: &str,
                                     stop_on_arg_gap: bool,
                                     start_off: usize|
     -> UnquotedActionScan {
        let bytes = tail.as_bytes();
        let last_sq = text_last_sq.and_then(|p| p.checked_sub(start_off));
        let mut out = String::with_capacity(if stop_on_arg_gap {
            tail.len().min(256)
        } else {
            tail.len()
        });
        let mut i = 0usize;
        let mut item_start = 0usize;
        let mut item_first_colon: Option<usize> = None;
        let mut item_has_non_ws_after_colon = false;
        let mut item_valid_name_before_colon = false;
        let mut item_is_known_action = false;
        let mut in_quote: Option<(char, usize)> = None;
        let mut prev_non_ws: Option<char> = None;
        let mut prev_char: Option<char> = None;
        let mut bad_quote_close = false;
        let mut reached_eol = true;
        let mut stray_quotes = 0usize;
        let mut quoted_spans: Vec<(usize, usize)> = Vec::new();

        while i < bytes.len() {
            let ch = tail[i..].chars().next().unwrap();
            if ch == '\\' {
                if bytes.get(i + 1) == Some(&b'\n') {
                    if lexer::line_starts_with_directive(&tail[i + 2..])
                        && in_quote.is_none_or(|(q, _)| {
                            lexer::line_is_standalone_directive(&tail[i + 2..], q)
                        })
                    {
                        break;
                    }
                    i += 2;
                    if in_quote.is_some() {
                        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                            i += 1;
                        }
                    }
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    if lexer::line_starts_with_directive(&tail[i + 3..])
                        && in_quote.is_none_or(|(q, _)| {
                            lexer::line_is_standalone_directive(&tail[i + 3..], q)
                        })
                    {
                        break;
                    }
                    i += 3;
                    if in_quote.is_some() {
                        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                            i += 1;
                        }
                    }
                    continue;
                }
            }
            if lexer::is_line_terminator(ch)
                || (ch == '\r' && bytes.get(i + 1) == Some(&b'\n'))
                || (ch == '\r' && lexer::line_starts_with_directive(&tail[i + 1..]))
            {
                break;
            }
            if let Some((q, q_start)) = in_quote {
                let ch_pos = i;
                let prev_before = prev_char;
                out.push(ch);
                i += ch.len_utf8();
                prev_char = Some(ch);
                if ch == q {
                    let after_next = {
                        let mut rem = &tail[i..];
                        loop {
                            if let Some(after) = rem.strip_prefix("\\\n") {
                                rem = after.trim_start_matches([' ', '\t']);
                                continue;
                            }
                            if let Some(after) = rem.strip_prefix("\\\r\n") {
                                rem = after.trim_start_matches([' ', '\t']);
                                continue;
                            }
                            break;
                        }
                        rem.chars().next()
                    };
                    let is_clean_delim = after_next.is_none_or(|n| {
                        lexer::is_line_terminator(n) || n.is_whitespace() || matches!(n, ',' | '#')
                    });
                    // Keep `'...'` open across interior contractions (`don't`)
                    // and escaped non-delimiter apostrophes (`don\'t`) when a
                    // later `'` exists, while still closing cleanly on
                    // `msg:'a\',chain` (`after_next == Some(',')`).
                    let keep_open = q == '\''
                        && !is_clean_delim
                        && last_sq.is_some_and(|p| p > ch_pos)
                        && (prev_before == Some('\\')
                            || (prev_before.is_some_and(|p| p.is_ascii_alphanumeric())
                                && after_next.is_some_and(|n| n.is_ascii_alphanumeric())));
                    if keep_open {
                        continue;
                    }
                    in_quote = None;
                    prev_non_ws = Some(ch);
                    quoted_spans.push((q_start, i));
                    if !is_clean_delim {
                        bad_quote_close = true;
                    }
                }
                continue;
            }
            if ch == '#' {
                break;
            }
            if stop_on_arg_gap && ch.is_whitespace() {
                let mut j = i;
                while j < bytes.len() {
                    let c = tail[j..].chars().next().unwrap();
                    if c == '\r'
                        && bytes.get(j + 1) != Some(&b'\n')
                        && lexer::line_starts_with_directive(&tail[j + 1..])
                    {
                        j = bytes.len();
                        break;
                    }
                    if c.is_whitespace() && !lexer::is_line_terminator(c) {
                        j += c.len_utf8();
                    } else if c == '\\' && bytes.get(j + 1) == Some(&b'\n') {
                        if lexer::line_starts_with_directive(&tail[j + 2..]) {
                            j = bytes.len();
                            break;
                        }
                        j += 2;
                    } else if c == '\\'
                        && bytes.get(j + 1) == Some(&b'\r')
                        && bytes.get(j + 2) == Some(&b'\n')
                    {
                        if lexer::line_starts_with_directive(&tail[j + 3..]) {
                            j = bytes.len();
                            break;
                        }
                        j += 3;
                    } else {
                        break;
                    }
                }
                if j >= bytes.len() {
                    break;
                }
                let next = tail[j..].chars().next().unwrap();
                if lexer::is_line_terminator(next) || next == '#' {
                    break;
                }
                // Never bridge whitespace from `,` into a quoted token (action
                // names after `,` are always unquoted), nor from `:` into a
                // standalone trailing quoted action list (`@pm foo msg: "id:1,..."`).
                if prev_non_ws == Some(',') && matches!(next, '"' | '\'') {
                    reached_eol = false;
                    break;
                }
                if prev_non_ws == Some(':')
                    && matches!(next, '"' | '\'')
                    && starts_standalone_trailing_quoted_actions(&tail[j..], item_start == 0)
                {
                    reached_eol = false;
                    break;
                }
                if matches!(prev_non_ws, Some(',' | ':')) || next == ',' {
                    out.push(' ');
                    prev_char = Some(' ');
                    i = j;
                    continue;
                }
                reached_eol = false;
                break;
            }
            if matches!(ch, '\'' | '"') {
                let opens_quoted = item_first_colon.is_some()
                    && !item_has_non_ws_after_colon
                    && item_valid_name_before_colon;
                let next_ch = tail[i + ch.len_utf8()..].chars().next();
                if opens_quoted {
                    in_quote = Some((ch, i));
                } else {
                    let is_midword_apostrophe = ch == '\''
                        && prev_char.is_some_and(|c| c.is_ascii_alphanumeric())
                        && next_ch.is_some_and(|c| c.is_ascii_alphanumeric());
                    let is_unquoted_action_val_quote =
                        item_is_known_action && item_has_non_ws_after_colon;
                    if !is_midword_apostrophe && !is_unquoted_action_val_quote {
                        stray_quotes += 1;
                    }
                }
                if item_first_colon.is_some() {
                    item_has_non_ws_after_colon = true;
                }
                out.push(ch);
                i += ch.len_utf8();
                prev_char = Some(ch);
                prev_non_ws = Some(ch);
                continue;
            }
            if ch == ':' {
                if item_first_colon.is_none() {
                    let colon_pos = out.len();
                    item_first_colon = Some(colon_pos);
                    let name = out[item_start..colon_pos].trim();
                    item_valid_name_before_colon = !name.is_empty()
                        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    item_is_known_action = !name.is_empty() && action::is_known_action_name(name);
                } else {
                    item_has_non_ws_after_colon = true;
                }
            } else if ch != ',' && !ch.is_whitespace() && item_first_colon.is_some() {
                item_has_non_ws_after_colon = true;
            }
            out.push(ch);
            i += ch.len_utf8();
            prev_char = Some(ch);
            if ch == ',' {
                item_start = out.len();
                item_first_colon = None;
                item_has_non_ws_after_colon = false;
                item_valid_name_before_colon = false;
                item_is_known_action = false;
            }
            if !ch.is_whitespace() {
                prev_non_ws = Some(ch);
            }
        }
        UnquotedActionScan {
            raw: out,
            closed_quotes: in_quote.is_none(),
            bad_quote_close,
            reached_eol,
            stray_quotes,
            consumed_bytes: i,
            quoted_spans,
        }
    };

    let looks_like_operator_tok = |toks: &[RawTok]| -> bool {
        let Some((raw, quote, _, _, _)) = toks.get(1) else {
            return false;
        };
        if quote.is_some() {
            return true;
        }
        if raw == "!" {
            return toks.len() >= 4;
        }
        (raw.starts_with('@') || raw.starts_with("!@"))
            && !raw.ends_with('\'')
            && !toks
                .get(2)
                .is_some_and(|(t, _, _, _, _)| t.trim_start().starts_with('@'))
    };

    // Whether a quoted or no-arg operator has an invalid actions tail (either
    // a single invalid unquoted token at `op_idx + 1`, or extra tokens after
    // `op_idx + 1` that do NOT form a clean contiguous unquoted action list).
    let has_broken_exact_tail = |toks: &[RawTok]| -> bool {
        if !looks_like_operator_tok(toks) {
            return false;
        }
        let op_idx = if toks[1].1.is_none() && toks[1].0 == "!" && toks.len() >= 4 {
            2
        } else {
            1
        };
        if toks.len() <= op_idx + 1 {
            return false;
        }
        let op_arity = if toks[op_idx].1.is_some() {
            None
        } else {
            Some(classify_unquoted_operator(&toks[op_idx].0))
        };
        let op_takes_exact_actions =
            op_arity.is_none() || op_arity == Some(UnquotedOperatorArity::KnownNoArg);
        if !op_takes_exact_actions {
            // Unquoted operand-taking (`@rx`, `@pm`, ...) or unknown `@op`
            // still needs a valid actions tail (either a final closed quoted
            // actions token or a clean unquoted action list scanning to EOL).
            let min_act_idx = if op_arity == Some(UnquotedOperatorArity::KnownWithArg) {
                op_idx + 2
            } else {
                op_idx + 1
            };
            if min_act_idx >= toks.len() {
                return true;
            }
            if toks.last().is_some_and(|t| t.1.is_some() && t.4) {
                return false;
            }
            let is_clean_unquoted_tail = |tok: &RawTok| -> Option<UnquotedActionScan> {
                if tok.1.is_some() {
                    return None;
                }
                let is_valid_starter = first_item_is_known_action(&tok.0)
                    || (in_chain && tok.0.trim().eq_ignore_ascii_case("chain"));
                if !is_valid_starter {
                    return None;
                }
                Some(scan_raw_unquoted_actions(&text[tok.2..], true, tok.2))
            };
            let mut eol_scans_left = 8usize;
            let mut k = min_act_idx;
            while k < toks.len() {
                if let Some(scan) = is_clean_unquoted_tail(&toks[k]) {
                    if scan.closed_quotes
                        && !scan.bad_quote_close
                        && scan.reached_eol
                        && scan.stray_quotes == 0
                    {
                        return false;
                    }
                    if scan.reached_eol {
                        eol_scans_left = eol_scans_left.saturating_sub(1);
                        if eol_scans_left == 0 {
                            break;
                        }
                        k += 1;
                    } else {
                        let skip_to = toks[k].2 + scan.consumed_bytes;
                        k += 1;
                        while k < toks.len() && toks[k].2 < skip_to {
                            k += 1;
                        }
                    }
                } else {
                    k += 1;
                }
            }
            // If decoy `msg:'a` starters exhausted the forward EOL budget,
            // probe the last few valid action starters from the tail as well.
            if eol_scans_left == 0 {
                let mut back_scans_left = 8usize;
                for tok in toks[min_act_idx..].iter().rev() {
                    if let Some(scan) = is_clean_unquoted_tail(tok) {
                        if scan.closed_quotes
                            && !scan.bad_quote_close
                            && scan.reached_eol
                            && scan.stray_quotes == 0
                        {
                            return false;
                        }
                        back_scans_left -= 1;
                        if back_scans_left == 0 {
                            break;
                        }
                    }
                }
            }
            return true;
        }
        let next_tok = &toks[op_idx + 1];
        let op_looks_like_non_op = toks[op_idx].1.is_some() && {
            let t = toks[op_idx].0.trim_start();
            !t.starts_with('@') && !t.starts_with("!@")
        };
        if toks.len() == op_idx + 2 {
            if next_tok.1.is_some() {
                if !next_tok.4 {
                    return true;
                }
                let t = next_tok.0.trim_start();
                return op_looks_like_non_op && (t.starts_with('@') || t.starts_with("!@"));
            }
            let is_valid_starter = first_item_is_known_action(&next_tok.0)
                || (in_chain && next_tok.0.trim().eq_ignore_ascii_case("chain"));
            if !is_valid_starter {
                return true;
            }
            let scan = scan_raw_unquoted_actions(&text[next_tok.2..], true, next_tok.2);
            return !(scan.closed_quotes
                && !scan.bad_quote_close
                && scan.reached_eol
                && scan.stray_quotes == 0);
        }
        let is_valid_starter = first_item_is_known_action(&next_tok.0)
            || (in_chain && next_tok.0.trim().eq_ignore_ascii_case("chain"));
        if next_tok.1.is_some() || !is_valid_starter {
            return true;
        }
        let scan = scan_raw_unquoted_actions(&text[next_tok.2..], true, next_tok.2);
        if !(scan.closed_quotes
            && !scan.bad_quote_close
            && scan.reached_eol
            && scan.stray_quotes == 0)
        {
            return true;
        }
        if op_looks_like_non_op {
            for tok in &toks[(op_idx + 2)..] {
                let t = tok.0.trim_start();
                if t.starts_with('@') || t.starts_with("!@") {
                    return true;
                }
            }
        }
        false
    };

    // Disable only the specific broken `'` offsets in token 0 (preserving
    // earlier valid items like `ARGS:'a#b'`, valid 2-token rules like
    // `ARGS:'a b' "@contains foo,chain"`, and valid spans with odd `"` like
    // `ARGS:'a"b'` whose following tokens remain balanced). Prioritize
    // candidates by descending structural suspicion tier (`@` > odd `"` >
    // even `"` > whitespace-only) and alternate tail/head within each tier so
    // decoy `ARGS:'a b'` spans at either end cannot exhaust the re-lex budget.
    let mut disabled_var_quotes: std::collections::HashSet<usize> =
        std::collections::HashSet::new();
    let mut res = tokenize_rule(&disabled_var_quotes, None);
    let mut var_relex_budget = 32usize;
    for _ in 0..16 {
        let mut added = false;
        if !res.explicit_broken_quotes.is_empty() {
            for pos in &res.explicit_broken_quotes {
                if disabled_var_quotes.insert(*pos) {
                    added = true;
                }
            }
            if added {
                res = tokenize_rule(&disabled_var_quotes, None);
                continue;
            }
        }
        let res_good_shape = res.tokens.len() >= 3
            && looks_like_operator_tok(&res.tokens)
            && !has_broken_exact_tail(&res.tokens);
        let needs_recovery =
            !res_good_shape || res.has_unterminated_quote || res.skipped_stray_backslash;
        if needs_recovery && !res.candidate_var_quotes.is_empty() && var_relex_budget > 0 {
            let mut ordered: Vec<usize> = Vec::with_capacity(res.candidate_var_quotes.len());
            for tier in (0u8..=3).rev() {
                let mut tier_positions: Vec<usize> = res
                    .candidate_var_quotes
                    .iter()
                    .filter(|&&(pos, t)| t == tier && !disabled_var_quotes.contains(&pos))
                    .map(|&(pos, _)| pos)
                    .collect();
                let mut lo = 0usize;
                let mut hi = tier_positions.len();
                while lo < hi {
                    hi -= 1;
                    ordered.push(tier_positions[hi]);
                    if lo < hi {
                        ordered.push(tier_positions[lo]);
                        lo += 1;
                    }
                }
                tier_positions.clear();
            }
            let mut improved = None;
            for pos in ordered {
                if var_relex_budget == 0 {
                    break;
                }
                var_relex_budget -= 1;
                let alt = tokenize_rule(&disabled_var_quotes, Some(pos));
                // Reject re-lexes that hide a previously closed single-quoted
                // variable span + real operator token behind an interior `#`
                // (including after stray `\`, e.g. `ARGS:'a "@rx b" "id:100,chain" \ #' "[unclosed"`),
                // while still allowing recovery when `res.tokens[1]` is plain
                // comment prose after `# users' rule`.
                let var_end = res.tokens[0].3;
                let res_has_real_op = res.tokens.len() >= 2 && looks_like_operator_tok(&res.tokens);
                let alt_truncated_by_var_hash = res_has_real_op
                    && alt.tokens.last().is_some_and(|last| {
                        last.3 < var_end
                            && text[last.3..var_end]
                                .trim_start_matches(|c: char| c.is_whitespace() || c == '\\')
                                .starts_with('#')
                    });
                if alt_truncated_by_var_hash {
                    continue;
                }
                let res_op_idx =
                    if res.tokens.len() >= 4 && res.tokens[1].1.is_none() && res.tokens[1].0 == "!"
                    {
                        2
                    } else {
                        1
                    };
                let res_has_at_op = res.tokens.get(res_op_idx).is_some_and(|t| {
                    let s = t.0.trim_start();
                    s.starts_with('@') || s.starts_with("!@")
                });
                let alt_op_idx =
                    if alt.tokens.len() >= 4 && alt.tokens[1].1.is_none() && alt.tokens[1].0 == "!"
                    {
                        2
                    } else {
                        1
                    };
                // Find the matching closing `'` of `pos` inside `res.tokens[0]`
                // using `Lexer::read_word_with_mode` rules so we never rip open
                // a validly closed single-quoted variable span before a real
                // operator (`ARGS:'a @pm foo id:1,chain,msg:' "@badop 1',"` or
                // `ARGS:'a @pm foo id:1,chain'|ARGS:y "@badop 1"`).
                let var_close_pos = if pos < var_end {
                    let mut i = pos + 1;
                    let tb = text.as_bytes();
                    let mut found = None;
                    while i < var_end {
                        let c = text[i..var_end].chars().next().unwrap();
                        if lexer::is_line_terminator(c)
                            || (c == '\r'
                                && tb.get(i + 1) != Some(&b'\n')
                                && lexer::line_starts_with_directive(&text[i + 1..]))
                        {
                            break;
                        }
                        if c == '\\'
                            && (text[i..].starts_with("\\\n") || text[i..].starts_with("\\\r\n"))
                        {
                            break;
                        }
                        if c == '\'' {
                            found = Some(i);
                            break;
                        }
                        i += c.len_utf8();
                    }
                    found
                } else {
                    None
                };
                let mut alt_act_closes_cleanly = false;
                if let Some(close_pos) = var_close_pos {
                    let res_op_is_quoted =
                        res.tokens.get(res_op_idx).is_some_and(|t| t.1.is_some());
                    let alt_op_is_quoted_at = alt.tokens.get(alt_op_idx).is_some_and(|t| {
                        t.1.is_some() && {
                            let s = t.0.trim_start();
                            s.starts_with('@') || s.starts_with("!@")
                        }
                    });
                    // Find the `alt` unquoted action token containing `close_pos`
                    // (which for operand-taking `@pm foo` is after `foo`, not
                    // `alt_op_idx + 1`) before deciding whether `res`'s quoted
                    // operator was actually embedded inside `msg:' "..."'`.
                    let mut act_close_quote_pos: Option<usize> = None;
                    let mut act_scan_failed = false;
                    let mut close_in_act_dq_span = false;
                    if let Some(alt_act) = alt.tokens.get((alt_op_idx + 1)..).and_then(|slice| {
                        slice
                            .iter()
                            .find(|t| t.1.is_none() && t.2 <= close_pos && close_pos < t.3)
                    }) {
                        let act_scan =
                            scan_raw_unquoted_actions(&text[alt_act.2..], true, alt_act.2);
                        let close_q = act_scan
                            .quoted_spans
                            .iter()
                            .find(|&&(qs, _)| alt_act.2 + qs == close_pos)
                            .map(|&(_, qe)| (alt_act.2 + qe).saturating_sub(1));
                        let closes_inside_res_quoted = close_q.is_some_and(|cqp| {
                            res.tokens[1..]
                                .iter()
                                .any(|rt| rt.1.is_some() && cqp > rt.2 && cqp < rt.3)
                        });
                        if closes_inside_res_quoted
                            || !act_scan.reached_eol
                            || act_scan.bad_quote_close
                            || (!act_scan.closed_quotes && !alt_op_is_quoted_at)
                        {
                            act_scan_failed = true;
                        } else {
                            act_close_quote_pos = close_q;
                            alt_act_closes_cleanly =
                                act_scan.closed_quotes && act_scan.stray_quotes == 0;
                        }
                    } else if let Some((rel_idx, dq_tok)) =
                        alt.tokens.get((alt_op_idx + 1)..).and_then(|slice| {
                            slice.iter().enumerate().find(|(_, t)| {
                                t.1 == Some(b'"') && t.4 && t.2 < close_pos && close_pos + 1 < t.3
                            })
                        })
                    {
                        let dq_idx = alt_op_idx + 1 + rel_idx;
                        // Never rip open a valid 2-token `<var> <quoted-@op>`
                        // rule solely because of a benign stray `\` between
                        // `<var>` and `<@op>`. Still allow recovery when `alt`'s
                        // `dq_tok` strictly spans `res`'s double-quoted `@op`
                        // and recovers a balanced escaped-quote pair
                        // (`\"@op...\"` closing at a non-word boundary inside
                        // `dq_tok`), or when `res` has a broken trailing tail.
                        let res_op_preceded_by_escaped_dq = res_op_is_quoted
                            && res.tokens[res_op_idx].1 == Some(b'"')
                            && dq_tok.2 < res.tokens[res_op_idx].2
                            && res.tokens[res_op_idx].3 <= dq_tok.3
                            && {
                                let res_op = &res.tokens[res_op_idx];
                                let pre = &text.as_bytes()[..res_op.2];
                                let odd_pre_bs =
                                    pre.iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1;
                                let mut bs = 0usize;
                                let mut escaped_dq_count = 0usize;
                                let mut last_close_clean = false;
                                let op_bytes = res_op.0.as_bytes();
                                for (bi, &b) in op_bytes.iter().enumerate() {
                                    if b == b'\\' {
                                        bs += 1;
                                    } else {
                                        if b == b'"' && bs % 2 == 1 {
                                            escaped_dq_count += 1;
                                            last_close_clean =
                                                op_bytes.get(bi + 1).is_none_or(|&nb| {
                                                    !nb.is_ascii_alphanumeric() && nb != b'_'
                                                });
                                        }
                                        bs = 0;
                                    }
                                }
                                odd_pre_bs && escaped_dq_count % 2 == 1 && last_close_clean
                            };
                        let res_is_clean_two_arg_at_op = res.tokens.len() == res_op_idx + 1
                            && res_op_is_quoted
                            && res_has_at_op
                            && !res.has_unterminated_quote
                            && !res_op_preceded_by_escaped_dq;
                        let res_allows_dq_span_recovery = !res_is_clean_two_arg_at_op
                            && (!res_has_at_op
                                || (res.has_unterminated_quote && !alt.has_unterminated_quote)
                                || (res.skipped_stray_backslash && !alt.skipped_stray_backslash)
                                || has_broken_exact_tail(&res.tokens));
                        if res_allows_dq_span_recovery
                            && dq_idx > alt_op_idx + 1
                            && alt.tokens[dq_idx - 1].1.is_none()
                            && alt.tokens[dq_idx - 1].0.ends_with(':')
                        {
                            let act_start = alt.tokens[dq_idx - 1].2;
                            let act_scan =
                                scan_raw_unquoted_actions(&text[act_start..], true, act_start);
                            let in_dq_span = act_scan.closed_quotes
                                && act_scan.reached_eol
                                && !act_scan.bad_quote_close
                                && act_scan.stray_quotes == 0
                                && act_scan.quoted_spans.iter().any(|&(qs, qe)| {
                                    text.as_bytes().get(act_start + qs) == Some(&b'"')
                                        && act_start + qs < close_pos
                                        && close_pos + 1 < act_start + qe
                                });
                            if in_dq_span {
                                close_in_act_dq_span = true;
                                alt_act_closes_cleanly = true;
                            }
                        } else if res_allows_dq_span_recovery
                            && dq_idx == alt.tokens.len() - 1
                            && alt.tokens.len() >= 3
                            && looks_like_operator_tok(&alt.tokens)
                        {
                            let s = summarize_action_slice(&dq_tok.0, Some(b'"'));
                            if s.has_known_non_chain || (in_chain && s.has_chain) {
                                close_in_act_dq_span = true;
                                alt_act_closes_cleanly = true;
                            }
                        }
                    }
                    fn strip_cont_ws(mut s: &str) -> &str {
                        loop {
                            s = s.trim_start_matches([' ', '\t']);
                            let skipped = lexer::skip_line_continuations(s);
                            if skipped.len() == s.len() {
                                return s;
                            }
                            s = skipped;
                        }
                    }
                    let after_comma_continues_actions = |after_comma: &str| -> bool {
                        let s = strip_cont_ws(after_comma);
                        let ne = s
                            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .unwrap_or(s.len());
                        let name = &s[..ne];
                        if name.is_empty() {
                            return false;
                        }
                        if action::is_known_action_name(name)
                            || (in_chain && name.eq_ignore_ascii_case("chain"))
                        {
                            return true;
                        }
                        // An unknown action token (`badact`, `badact:1`, `badact,status:403`)
                        // is itself why the rule failed compilation; accept it unless it
                        // looks like a `,COLLECTION:key` variable union (`ARGS:b`) without
                        // any subsequent comma-joined known action before whitespace/quotes.
                        let unquoted_prefix_end = s
                            .find(|c: char| {
                                c == '"'
                                    || c == '\''
                                    || c == '#'
                                    || c == '\r'
                                    || lexer::is_line_terminator(c)
                            })
                            .unwrap_or(s.len());
                        let prefix_slice = &s[..unquoted_prefix_end];
                        let has_later_known = prefix_slice
                            .split(',')
                            .skip(1)
                            .take_while(|item| {
                                let t = item.trim_start_matches([' ', '\t']);
                                !t.is_empty()
                            })
                            .any(|item| {
                                let item = item.trim_start_matches([' ', '\t']);
                                let ie = item
                                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                                    .unwrap_or(item.len());
                                let iname = &item[..ie];
                                !iname.is_empty()
                                    && (action::is_known_action_name(iname)
                                        || (in_chain && iname.eq_ignore_ascii_case("chain")))
                            });
                        if has_later_known {
                            return true;
                        }
                        let looks_like_var_union = s[ne..].starts_with(':')
                            && name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
                        !looks_like_var_union
                    };
                    let res_closes_as_sq_token = act_close_quote_pos.is_some_and(|cqp| {
                        res.tokens[(res_op_idx + 1)..].iter().any(|rt| {
                            (rt.1 == Some(b'\'') && rt.2 == cqp)
                                || (rt.1.is_none() && rt.2 < cqp && cqp < rt.3 && {
                                    let after = strip_cont_ws(&text[cqp + 1..]);
                                    after.is_empty()
                                        || after.starts_with('#')
                                        || after.starts_with('\r')
                                        || after
                                            .chars()
                                            .next()
                                            .is_some_and(lexer::is_line_terminator)
                                        || after
                                            .strip_prefix(',')
                                            .is_some_and(after_comma_continues_actions)
                                })
                        })
                    });
                    // When `res` already has a quoted operator (`"@badop 1',"`,
                    // `"@badop 1',`, `"foo',"`, or `"foo" bar`), never rip open
                    // a closed single-quoted variable unless `res` itself has the
                    // matching closing `'` right after the quoted token
                    // (`msg:' "@rx foo"',chain` / `msg:' "@rx foo" x'`) or `alt`
                    // upgrades a non-`@` 3+-token rule into a genuine quoted `@op`.
                    if res_op_is_quoted
                        && !res_closes_as_sq_token
                        && !close_in_act_dq_span
                        && (res_has_at_op || res.tokens.len() == 2 || !alt_op_is_quoted_at)
                    {
                        continue;
                    }
                    // A broken `ARGS:'bad` stealing `'` from an action value
                    // closes on a `:`-preceded opener (`msg:'`), a literal
                    // trailing apostrophe inside a known unquoted action value
                    // (`tag:users',status:403,chain` or `tag:users',badact,...`),
                    // a literal `'` inside a closed double-quoted action value
                    // (`msg:"users' foo",status:403`), or directly on a quoted
                    // `@op` opener (`ARGS:'bad '@rx x'`); any other closing `'`
                    // before trailing tokens (`chain'`, `chain'|ARGS:y`,
                    // `... "id:...,chain"' foo`) is a genuine closed variable span.
                    let alt_opens_quoted_op_at_close =
                        alt_op_is_quoted_at && alt.tokens[alt_op_idx].2 == close_pos;
                    let is_action_val_literal_sq = strip_cont_ws(&text[close_pos + 1..])
                        .strip_prefix(',')
                        .is_some_and(|after_comma| {
                            after_comma_continues_actions(after_comma)
                                && text[pos + 1..close_pos]
                                    .rsplit(|c: char| c == ',' || c.is_whitespace())
                                    .next()
                                    .is_some_and(|seg| {
                                        seg.split_once(':').is_some_and(|(name, val)| {
                                            !name.is_empty()
                                                && action::is_known_action_name(name)
                                                && !val.is_empty()
                                                && !val.starts_with(['\'', '"'])
                                        })
                                    })
                        });
                    if alt.tokens.last().is_some_and(|last| last.2 >= var_end)
                        && !alt_opens_quoted_op_at_close
                        && !text[pos + 1..close_pos].trim_end().ends_with(':')
                        && !is_action_val_literal_sq
                        && !close_in_act_dq_span
                    {
                        continue;
                    }
                    if act_scan_failed {
                        continue;
                    }
                    // Splitting a validly closed single-quoted variable span
                    // must never produce an unterminated quoted token in `alt`
                    // (e.g. `ARGS:'a @pm foo "id:...,chain"' foo`), unless that
                    // unterminated token is solely the closing quote of an
                    // unquoted `action:'... '` span that `act_scan` verified
                    // closed cleanly to EOL.
                    if alt.has_unterminated_quote && !alt_act_closes_cleanly {
                        continue;
                    }
                }
                let alt_good_shape = alt.tokens.len() >= 3
                    && looks_like_operator_tok(&alt.tokens)
                    && !has_broken_exact_tail(&alt.tokens);
                let alt_exposes_at_op_and_actions = !res_has_at_op
                    && alt.tokens.len() > alt_op_idx + 1
                    && {
                        let op_s = alt.tokens[alt_op_idx].0.trim_start();
                        op_s.starts_with('@') || op_s.starts_with("!@")
                    }
                    && {
                        let act = &alt.tokens[alt_op_idx + 1];
                        let is_act = first_item_is_known_action(&act.0)
                            || (in_chain && act.0.trim().eq_ignore_ascii_case("chain"));
                        if !is_act {
                            false
                        } else if act.1.is_some() {
                            // Quoted actions token must be the final token on
                            // the line; trailing tokens (`'`, `"foo"`) prove
                            // we split a valid single-quoted variable key.
                            alt.tokens.len() == alt_op_idx + 2
                        } else {
                            // Unquoted actions tail must reach EOL cleanly
                            // rather than stopping before a closing `'` and
                            // real operator token.
                            let scan = scan_raw_unquoted_actions(&text[act.2..], true, act.2);
                            scan.reached_eol && !scan.bad_quote_close
                        }
                    };
                let alt_clean = (!alt.has_unterminated_quote || alt_act_closes_cleanly)
                    && !alt.skipped_stray_backslash
                    && alt.tokens.len() >= 3
                    && !has_broken_exact_tail(&alt.tokens);
                let better = if !res_good_shape && (alt_good_shape || alt_exposes_at_op_and_actions)
                {
                    // Structural repair: turning a misaligned variable span into
                    // a valid `<var> <op> <actions>` rule wins even when the real
                    // rule itself also contains a stray backslash or an unclosed
                    // trailing quote.
                    true
                } else if res.has_unterminated_quote || res.skipped_stray_backslash {
                    alt_clean
                } else {
                    alt_clean && alt_good_shape
                };
                if better {
                    improved = Some((pos, alt));
                    break;
                }
            }
            if let Some((pos, alt)) = improved {
                disabled_var_quotes.insert(pos);
                res = alt;
                continue;
            }
        }
        break;
    }

    let tokens = res.tokens;
    if tokens.len() < 3 {
        return false;
    }

    fn ends_with_known_action_colon(tok: &str) -> bool {
        let mut s = tok;
        loop {
            s = s.trim_end_matches([' ', '\t']);
            if let Some(rest) = s.strip_suffix("\\\r\n").or_else(|| s.strip_suffix("\\\n")) {
                s = rest;
            } else {
                break;
            }
        }
        let Some(before_colon) = s.strip_suffix(':') else {
            return false;
        };
        let last_seg = before_colon.rsplit(',').next().unwrap_or("");
        let mut clean = String::new();
        let mut rem = last_seg;
        let mut has_name = false;
        let mut ended_ws = false;
        while !rem.is_empty() {
            let skipped = lexer::skip_line_continuations(rem);
            if skipped.len() != rem.len() {
                rem = skipped;
                continue;
            }
            let ch = rem.chars().next().unwrap();
            rem = &rem[ch.len_utf8()..];
            if ch.is_whitespace() {
                if has_name {
                    ended_ws = true;
                }
            } else if ch.is_ascii_alphanumeric() || ch == '_' {
                if ended_ws {
                    return false;
                }
                has_name = true;
                clean.push(ch);
            } else {
                return false;
            }
        }
        has_name && action::is_known_action_name(&clean)
    }

    // Strict adjacency between a known `action:`-ending unquoted word and a
    // following quoted token (`msg:"foo"` yes, `tag::"..."` and
    // `@pm javascript:"id:100,..."` no).
    fn is_colon_adjacent(text: &str, prev: &RawTok, cur: &RawTok) -> bool {
        prev.1.is_none()
            && ends_with_known_action_colon(&prev.0)
            && cur.1.is_some()
            && lexer::skip_line_continuations(&text[prev.3..cur.2]).is_empty()
    }

    #[derive(Clone, Copy)]
    struct ActiveQuote {
        q: char,
        opener: usize,
        in_comma_list: bool,
        known_opener: bool,
        has_id_or_chain: bool,
        has_phase: bool,
        has_disruptive: bool,
    }

    fn extract_candidate<'a>(
        text: &str,
        toks: &'a [RawTok],
        idx: usize,
        max_end: usize,
        active_before: &[Option<ActiveQuote>],
        attached_before: &[bool],
        range_start: usize,
    ) -> Option<(std::borrow::Cow<'a, str>, Option<u8>, usize)> {
        let (raw, outer_quote, _, _, _) = toks.get(idx)?;
        if outer_quote.is_some() {
            return Some((
                std::borrow::Cow::Borrowed(raw.as_str()),
                *outer_quote,
                idx + 1,
            ));
        }
        let end_bound = max_end.min(toks.len());
        let mut next = idx + 1;
        let mut joined: Option<String> = None;
        while next < end_bound {
            let cur = joined.as_deref().unwrap_or(raw.as_str());
            let glued =
                lexer::skip_line_continuations(&text[toks[next - 1].3..toks[next].2]).is_empty();
            let in_open_quote = next >= range_start
                && active_before
                    .get(next - range_start)
                    .is_some_and(|a| a.is_some());
            if toks[next].1.is_none()
                && (glued
                    || in_open_quote
                    || cur.ends_with(',')
                    || cur.ends_with(':')
                    || toks[next].0.starts_with(','))
            {
                let buf = joined.get_or_insert_with(|| raw.clone());
                if !glued {
                    buf.push(' ');
                }
                buf.push_str(&toks[next].0);
                next += 1;
            } else if let Some(q) = toks[next].1 {
                let attached = next >= range_start
                    && attached_before
                        .get(next - range_start)
                        .copied()
                        .unwrap_or(false);
                if in_open_quote
                    || attached
                    || is_colon_adjacent(text, &toks[next - 1], &toks[next])
                {
                    let buf = joined.get_or_insert_with(|| raw.clone());
                    if !glued {
                        buf.push(' ');
                    }
                    buf.push(q as char);
                    buf.push_str(&toks[next].0);
                    if toks[next].4 {
                        buf.push(q as char);
                    }
                    next += 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        let text = match joined {
            Some(buf) => std::borrow::Cow::Owned(buf),
            None => std::borrow::Cow::Borrowed(raw.as_str()),
        };
        Some((text, None, next))
    }

    // Handle space-separated negation (`SecRule ARGS ! "@rx foo" "id:1,chain"`
    // and `SecRule ARGS ! "@contains foo,chain"` with no actions token).
    let op_idx = if tokens[1].1.is_none() && tokens[1].0 == "!" {
        if tokens.len() >= 4 || tokens[2].0.trim_start().starts_with('@') {
            2
        } else {
            let s = summarize_action_slice(&tokens[2].0, tokens[2].1);
            if s.has_known_non_chain {
                1
            } else {
                2
            }
        }
    } else {
        1
    };
    if tokens.len() <= op_idx + 1 {
        return false;
    }

    let eval_exact_action_at = |idx: usize| -> bool {
        if tokens[idx].1.is_some() {
            return summarize_action_slice(&tokens[idx].0, tokens[idx].1).has_chain;
        }
        // Unquoted actions at the exact actions position: scan the raw tail of
        // the logical line from `tokens[idx].2` (stripping any trailing
        // unquoted `#` comment and collapsing `\`+LF continuations) so spaced
        // values (`id: 100`), double-quoted values (`msg:"foo"`), and unknown
        // single-quoted actions (`customact:'a b'`) never truncate `,chain`.
        let raw_tail = scan_raw_unquoted_actions(&text[tokens[idx].2..], false, tokens[idx].2).raw;
        summarize_action_slice(&raw_tail, None).has_chain
    };

    if tokens[op_idx].1.is_some() {
        // Quoted operator (`"@op arg"`): actions are strictly `tokens[op_idx + 1]`.
        return eval_exact_action_at(op_idx + 1);
    }

    struct StrayEolCandidate {
        start_off: usize,
        stray_quotes: usize,
        quoted_spans: Vec<(usize, usize)>,
        summary: action::RawActionsSummary,
    }

    // Whether `tok` leaves a `q`-quoted action value open at its end
    // (skipping interior `don't` / `don\'t` contractions inside `'...'`
    fn strip_ws_and_conts(mut s: &str) -> &str {
        loop {
            let t = s.trim_start_matches(|c: char| {
                c.is_whitespace() && !lexer::is_line_terminator(c) && c != '\r'
            });
            let skipped = lexer::skip_line_continuations(t);
            if skipped.len() == s.len() {
                return t;
            }
            s = skipped;
        }
    }
    fn strip_end_ws_and_conts(mut s: &str) -> &str {
        loop {
            s = s.trim_end_matches([' ', '\t']);
            if let Some(rest) = s.strip_suffix("\\\r\n").or_else(|| s.strip_suffix("\\\n")) {
                s = rest;
            } else {
                return s;
            }
        }
    }
    let update_action_prefix_state = |ch: char,
                                      seg_has_name: &mut bool,
                                      seg_ended_ws: &mut bool,
                                      seg_in_colons: &mut bool,
                                      seg_non_ws_after_colon: &mut bool,
                                      seg_bad: &mut bool| {
        if ch == ',' {
            *seg_has_name = false;
            *seg_ended_ws = false;
            *seg_in_colons = false;
            *seg_non_ws_after_colon = false;
            *seg_bad = false;
        } else if ch == ':' {
            if *seg_in_colons {
                *seg_non_ws_after_colon = true;
                *seg_bad = true;
            } else {
                *seg_in_colons = true;
            }
        } else if ch.is_whitespace() {
            if *seg_in_colons {
                if *seg_non_ws_after_colon {
                    *seg_bad = true;
                }
            } else if *seg_has_name {
                *seg_ended_ws = true;
            }
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            if *seg_in_colons {
                *seg_non_ws_after_colon = true;
                *seg_bad = true;
            } else if *seg_ended_ws {
                *seg_bad = true;
            } else {
                *seg_has_name = true;
            }
        } else {
            if *seg_in_colons {
                *seg_non_ws_after_colon = true;
            }
            *seg_bad = true;
        }
    };
    let seg_name_is_known_action = |raw_name: &str| -> bool {
        let trimmed = strip_end_ws_and_conts(strip_ws_and_conts(raw_name));
        if trimmed.contains('\\') {
            let mut clean = String::with_capacity(trimmed.len());
            let mut s = trimmed;
            while !s.is_empty() {
                let skipped = lexer::skip_line_continuations(s);
                if skipped.len() != s.len() {
                    s = skipped;
                    continue;
                }
                let ch = s.chars().next().unwrap();
                clean.push(ch);
                s = &s[ch.len_utf8()..];
            }
            let name = clean.trim();
            !name.is_empty() && action::is_known_action_name(name)
        } else {
            !trimmed.is_empty() && action::is_known_action_name(trimmed)
        }
    };
    // just like `scan_raw_unquoted_actions`).
    let token_leaves_quote_open = |tok: &str, q: char| -> bool {
        let mut in_q = false;
        let mut prev: Option<char> = None;
        let mut seg_has_name = false;
        let mut seg_ended_ws = false;
        let mut seg_in_colons = false;
        let mut seg_non_ws_after_colon = false;
        let mut seg_bad = false;
        let mut i = 0usize;
        while i < tok.len() {
            let skipped = lexer::skip_line_continuations(&tok[i..]);
            if skipped.len() != tok.len() - i {
                i = tok.len() - skipped.len();
                continue;
            }
            let ch = tok[i..].chars().next().unwrap();
            let next_i = i + ch.len_utf8();
            if ch == q {
                let after = lexer::skip_line_continuations(&tok[next_i..]);
                let next = after.chars().next();
                let is_clean_delim = next.is_none_or(|n| {
                    lexer::is_line_terminator(n) || n.is_whitespace() || matches!(n, ',' | '#')
                });
                let is_mid_word = q == '\''
                    && prev.is_some_and(|p| p.is_ascii_alphanumeric())
                    && next.is_some_and(|n| n.is_ascii_alphanumeric());
                if !in_q {
                    let is_action_opener = i == 0
                        || (seg_in_colons && !seg_non_ws_after_colon && !seg_bad && seg_has_name);
                    if is_action_opener && !is_mid_word {
                        in_q = true;
                    }
                } else {
                    let keep_open =
                        q == '\'' && !is_clean_delim && (prev == Some('\\') || is_mid_word);
                    if !keep_open {
                        in_q = false;
                    }
                }
            }
            update_action_prefix_state(
                ch,
                &mut seg_has_name,
                &mut seg_ended_ws,
                &mut seg_in_colons,
                &mut seg_non_ws_after_colon,
                &mut seg_bad,
            );
            prev = Some(ch);
            i = next_i;
        }
        in_q
    };
    // Returns the byte offset immediately after the first clean closing `q` in
    // `tok` before any `action:q` opener (e.g. `world'`, `t:none',status:403`,
    // `detected:'`, `detected:',status:403`, `b',logdata:'c`, `',status:403`).
    let find_earlier_quote_close_end = |tok: &str, q: char| -> Option<usize> {
        let mut seg_has_name = false;
        let mut seg_ended_ws = false;
        let mut seg_in_colons = false;
        let mut seg_non_ws_after_colon = false;
        let mut seg_bad = false;
        let mut seg_start = 0usize;
        let mut colon_pos: Option<usize> = None;
        let mut i = 0usize;
        while i < tok.len() {
            let skipped = lexer::skip_line_continuations(&tok[i..]);
            if skipped.len() != tok.len() - i {
                i = tok.len() - skipped.len();
                continue;
            }
            let ch = tok[i..].chars().next().unwrap();
            let next_i = i + ch.len_utf8();
            if ch == q {
                let after = lexer::skip_line_continuations(&tok[next_i..]);
                let next = after.chars().next();
                let is_clean_delim = next.is_none_or(|n| {
                    lexer::is_line_terminator(n) || n.is_whitespace() || matches!(n, ',' | '#')
                });
                let is_action_opener = seg_in_colons
                    && !seg_non_ws_after_colon
                    && !seg_bad
                    && seg_has_name
                    && (!is_clean_delim
                        || colon_pos
                            .is_some_and(|cp| seg_name_is_known_action(&tok[seg_start..cp])));
                if is_action_opener {
                    return None;
                }
                if is_clean_delim {
                    return Some(next_i);
                }
            }
            if ch == ',' {
                seg_start = next_i;
                colon_pos = None;
            } else if ch == ':' && !seg_in_colons {
                colon_pos = Some(i);
            }
            update_action_prefix_state(
                ch,
                &mut seg_has_name,
                &mut seg_ended_ws,
                &mut seg_in_colons,
                &mut seg_non_ws_after_colon,
                &mut seg_bad,
            );
            i = next_i;
        }
        None
    };
    let token_closes_earlier_quote =
        |tok: &str, q: char| -> bool { find_earlier_quote_close_end(tok, q).is_some() };
    // Inside an already-active `InQuote { q }`, any clean-delimited `q` closes
    // the active quote (even after literal `msg:` or `tag:` text inside the value).
    let contains_clean_delim_quote = |tok: &str, q: char| -> bool {
        let mut i = 0usize;
        while i < tok.len() {
            let skipped = lexer::skip_line_continuations(&tok[i..]);
            if skipped.len() != tok.len() - i {
                i = tok.len() - skipped.len();
                continue;
            }
            let ch = tok[i..].chars().next().unwrap();
            let next_i = i + ch.len_utf8();
            if ch == q {
                let after = lexer::skip_line_continuations(&tok[next_i..]);
                if after.chars().next().is_none_or(|n| {
                    lexer::is_line_terminator(n) || n.is_whitespace() || matches!(n, ',' | '#')
                }) {
                    return true;
                }
            }
            i = next_i;
        }
        false
    };
    let ends_with_action_colon = |tok: &str| -> bool {
        let trimmed = strip_end_ws_and_conts(tok);
        let Some(before_colon) = trimmed.strip_suffix(':') else {
            return false;
        };
        let last_seg = before_colon.rsplit(',').next().unwrap_or("");
        let mut s = strip_ws_and_conts(last_seg);
        let mut has_name = false;
        let mut ended_ws = false;
        while !s.is_empty() {
            let skipped = lexer::skip_line_continuations(s);
            if skipped.len() != s.len() {
                s = skipped;
                continue;
            }
            let ch = s.chars().next().unwrap();
            s = &s[ch.len_utf8()..];
            if matches!(ch, ' ' | '\t') {
                if has_name {
                    ended_ws = true;
                }
            } else if (ch.is_ascii_alphanumeric() || ch == '_') && !ended_ws {
                has_name = true;
            } else {
                return false;
            }
        }
        has_name
    };
    // Whether `tok` (raw inner slice of a `q`-quoted token) contains an
    // *unbalanced* odd-backslash `\q` followed (after optional ws/continuations)
    // by `,`, `#`, or EOL — which closes an unquoted `action:"...\"` or
    // `action:'...\'` value in `action::parse_actions` while Pass-1 `Lexer`
    // kept reading past the escaped quote. Balanced inner escaped-quote pairs
    // such as `msg:\"foo\"` or `msg:'x\",b'` inside a valid standalone quoted
    // action list return `false`.
    let has_unbalanced_escaped_quote_before_delim = |tok: &str, q: char| -> bool {
        let other_q = if q == '"' { '\'' } else { '"' };
        let mut bs_run = 0usize;
        let mut in_inner_q: Option<char> = None;
        let mut seg_has_name = false;
        let mut seg_ended_ws = false;
        let mut seg_in_colons = false;
        let mut seg_non_ws_after_colon = false;
        let mut seg_bad = false;
        let mut i = 0usize;
        while i < tok.len() {
            let skipped = lexer::skip_line_continuations(&tok[i..]);
            if skipped.len() != tok.len() - i {
                i = tok.len() - skipped.len();
                continue;
            }
            let c = tok[i..].chars().next().unwrap();
            let next_i = i + c.len_utf8();
            if c == '\\' {
                bs_run += 1;
            } else {
                let escaped = bs_run % 2 == 1;
                let escaped_q = c == q && escaped;
                let after = strip_ws_and_conts(&tok[next_i..]);
                let at_delim = after.is_empty() || after.starts_with([',', '#']);
                if let Some(iq) = in_inner_q {
                    if (iq == q && escaped_q && at_delim)
                        || (iq == other_q && c == other_q && !escaped && at_delim)
                    {
                        in_inner_q = None;
                        seg_non_ws_after_colon = true;
                    }
                } else if escaped_q {
                    if seg_in_colons
                        && !seg_non_ws_after_colon
                        && !seg_bad
                        && seg_has_name
                        && !at_delim
                    {
                        in_inner_q = Some(q);
                    } else if at_delim {
                        return true;
                    } else {
                        update_action_prefix_state(
                            c,
                            &mut seg_has_name,
                            &mut seg_ended_ws,
                            &mut seg_in_colons,
                            &mut seg_non_ws_after_colon,
                            &mut seg_bad,
                        );
                    }
                } else if c == other_q
                    && !escaped
                    && seg_in_colons
                    && !seg_non_ws_after_colon
                    && !seg_bad
                    && seg_has_name
                    && !at_delim
                {
                    in_inner_q = Some(other_q);
                } else {
                    update_action_prefix_state(
                        c,
                        &mut seg_has_name,
                        &mut seg_ended_ws,
                        &mut seg_in_colons,
                        &mut seg_non_ws_after_colon,
                        &mut seg_bad,
                    );
                }
                bs_run = 0;
            }
            i = next_i;
        }
        false
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RawActState {
        Outside,
        Unquoted {
            has_colon: bool,
            non_ws_after_colon: bool,
            seg_has_name: bool,
            seg_ended_ws: bool,
            seg_bad: bool,
            ended_comma: bool,
            ended_colon: bool,
            in_comma_list: bool,
            is_action_seq: bool,
            just_closed_val: bool,
            has_id_or_chain: bool,
            has_phase: bool,
            has_disruptive: bool,
        },
        InQuote {
            q: char,
            opener_tok: usize,
            in_comma_list: bool,
            known_opener: bool,
            has_id_or_chain: bool,
            has_phase: bool,
            has_disruptive: bool,
        },
    }

    // Single-pass `action::parse_actions`-compatible quote-state simulator
    // over raw rule bytes `text[tok.2..tok.3]`, tracking arbitrary interleaved
    // `'`/`"`, `\"`/`\'` before delimiters, mid-value literal quotes
    // (`tag:a"b"`), apostrophes inside `"..."`, and `\`+LF continuations.
    let advance_raw_action_state = |state: &mut RawActState,
                                    abs_start: usize,
                                    abs_end: usize,
                                    tok_idx: usize,
                                    prev_ch: &mut Option<char>| {
        let mut abs = abs_start;
        while abs < abs_end {
            let skipped = lexer::skip_line_continuations(&text[abs..]);
            let skip_len = text.len() - abs - skipped.len();
            if skip_len > 0 {
                abs = (abs + skip_len).min(abs_end);
                continue;
            }
            let ch = text[abs..abs_end].chars().next().unwrap();
            let next_abs = abs + ch.len_utf8();
            match *state {
                RawActState::InQuote {
                    q,
                    in_comma_list,
                    has_id_or_chain,
                    has_phase,
                    has_disruptive,
                    ..
                } => {
                    if ch == q {
                        let after = lexer::skip_line_continuations(&text[next_abs..]);
                        let next = after.chars().next();
                        let is_clean_delim = next.is_none_or(|n| {
                            lexer::is_line_terminator(n)
                                || n.is_whitespace()
                                || matches!(n, ',' | '#')
                        });
                        let is_mid_word = q == '\''
                            && prev_ch.is_some_and(|p| p.is_ascii_alphanumeric())
                            && next.is_some_and(|n| n.is_ascii_alphanumeric());
                        let keep_open =
                            q == '\'' && !is_clean_delim && (*prev_ch == Some('\\') || is_mid_word);
                        if !keep_open {
                            *state = RawActState::Unquoted {
                                has_colon: true,
                                non_ws_after_colon: true,
                                seg_has_name: true,
                                seg_ended_ws: false,
                                seg_bad: false,
                                ended_comma: false,
                                ended_colon: false,
                                in_comma_list,
                                is_action_seq: true,
                                just_closed_val: true,
                                has_id_or_chain,
                                has_phase,
                                has_disruptive,
                            };
                        }
                    }
                    *prev_ch = Some(ch);
                }
                RawActState::Unquoted {
                    ref mut has_colon,
                    ref mut non_ws_after_colon,
                    ref mut seg_has_name,
                    ref mut seg_ended_ws,
                    ref mut seg_bad,
                    ref mut ended_comma,
                    ref mut ended_colon,
                    ref mut in_comma_list,
                    is_action_seq,
                    ref mut just_closed_val,
                    has_id_or_chain,
                    has_phase,
                    has_disruptive,
                } => {
                    if ch == ',' {
                        *has_colon = false;
                        *non_ws_after_colon = false;
                        *seg_has_name = false;
                        *seg_ended_ws = false;
                        *seg_bad = false;
                        *ended_comma = true;
                        *ended_colon = false;
                        *in_comma_list = true;
                        *just_closed_val = false;
                    } else if ch == '\'' || ch == '"' {
                        let after = lexer::skip_line_continuations(&text[next_abs..]);
                        let next = after.chars().next();
                        let is_mid_word = ch == '\''
                            && prev_ch.is_some_and(|p| p.is_ascii_alphanumeric())
                            && next.is_some_and(|n| n.is_ascii_alphanumeric());
                        let can_open = *has_colon
                            && !*non_ws_after_colon
                            && *seg_has_name
                            && !*seg_bad
                            && !is_mid_word;
                        if can_open {
                            let icl = *in_comma_list;
                            *state = RawActState::InQuote {
                                q: ch,
                                opener_tok: tok_idx,
                                in_comma_list: icl,
                                known_opener: is_action_seq,
                                has_id_or_chain,
                                has_phase,
                                has_disruptive,
                            };
                        } else {
                            if *has_colon {
                                *non_ws_after_colon = true;
                            }
                            *seg_bad = true;
                            *ended_comma = false;
                            *ended_colon = false;
                            *just_closed_val = false;
                        }
                    } else if ch == ':' {
                        if *has_colon {
                            *non_ws_after_colon = true;
                            *seg_bad = true;
                            *ended_colon = false;
                        } else {
                            *has_colon = true;
                            *ended_colon = !*seg_bad && *seg_has_name;
                        }
                        *ended_comma = false;
                        *just_closed_val = false;
                    } else if ch.is_whitespace() {
                        if *has_colon {
                            if *non_ws_after_colon {
                                *seg_bad = true;
                            }
                        } else if *seg_has_name {
                            *seg_ended_ws = true;
                        }
                    } else if ch.is_ascii_alphanumeric() || ch == '_' {
                        if *has_colon {
                            *non_ws_after_colon = true;
                            *ended_colon = false;
                        } else if *seg_ended_ws {
                            *seg_bad = true;
                        } else {
                            *seg_has_name = true;
                        }
                        *ended_comma = false;
                        *just_closed_val = false;
                    } else {
                        if *has_colon {
                            *non_ws_after_colon = true;
                            *ended_colon = false;
                        }
                        *seg_bad = true;
                        *ended_comma = false;
                        *just_closed_val = false;
                    }
                    *prev_ch = Some(ch);
                }
                RawActState::Outside => {
                    *prev_ch = Some(ch);
                }
            }
            abs = next_abs;
        }
    };

    type ActiveQuoteBefore = Option<ActiveQuote>;
    type SimulatedActStates = (
        Vec<ActiveQuoteBefore>,
        Vec<bool>,
        Vec<bool>,
        Vec<Option<usize>>,
        Vec<Option<usize>>,
    );

    // Simulate `RawActState` across `tokens[range_start..]` in O(N) total time,
    // recording `active_quote_before[i]`, `attached_before[i]`, and
    // `in_action_comma_list_before[i]` for every token and updating nearest
    // per-quote opener indices for `tail_probes`.
    let simulate_raw_action_states = |range_start: usize| -> SimulatedActStates {
        let len = tokens.len().saturating_sub(range_start);
        let mut active_before = vec![None; len];
        let mut attached_before = vec![false; len];
        let mut in_action_comma_list_before = vec![false; len];
        let mut prev_open_sq = vec![None; len];
        let mut prev_open_dq = vec![None; len];
        let mut last_sq: Option<usize> = None;
        let mut last_dq: Option<usize> = None;
        let mut state = RawActState::Outside;
        let mut prev_ch: Option<char> = None;

        for idx in range_start..tokens.len() {
            let rel = idx - range_start;
            match state {
                RawActState::InQuote {
                    q,
                    opener_tok,
                    in_comma_list,
                    known_opener,
                    has_id_or_chain,
                    has_phase,
                    has_disruptive,
                } => {
                    active_before[rel] = Some(ActiveQuote {
                        q,
                        opener: opener_tok,
                        in_comma_list,
                        known_opener,
                        has_id_or_chain,
                        has_phase,
                        has_disruptive,
                    });
                }
                RawActState::Unquoted {
                    in_comma_list: true,
                    is_action_seq: true,
                    ..
                } => {
                    in_action_comma_list_before[rel] = true;
                }
                _ => {}
            }
            prev_open_sq[rel] = last_sq;
            prev_open_dq[rel] = last_dq;

            let t = &tokens[idx];
            let glued_or_cont = idx > range_start
                && lexer::skip_line_continuations(&text[tokens[idx - 1].3..t.2]).is_empty();
            if !glued_or_cont {
                prev_ch = Some(' ');
            }

            if let Some(q_byte) = t.1 {
                let q_char = q_byte as char;
                let attached = match state {
                    RawActState::InQuote { .. } => true,
                    RawActState::Unquoted {
                        has_colon,
                        ended_colon,
                        non_ws_after_colon,
                        seg_bad,
                        in_comma_list,
                        is_action_seq,
                        just_closed_val,
                        ..
                    } => {
                        let in_active_comma_list = in_comma_list && is_action_seq;
                        let glued_after_closed_val = glued_or_cont && just_closed_val;
                        let glued_mid_action_val = glued_or_cont
                            && has_colon
                            && non_ws_after_colon
                            && (!seg_bad || in_active_comma_list)
                            && is_action_seq
                            && !first_item_is_known_action(&t.0);
                        let glued_to_next = tokens.get(idx + 1).is_some_and(|next| {
                            lexer::skip_line_continuations(&text[t.3..next.2]).is_empty()
                        });
                        let colon_with_known_or_list = ended_colon
                            && !non_ws_after_colon
                            && (ends_with_known_action_colon(&tokens[idx - 1].0)
                                || (in_active_comma_list
                                    && ends_with_action_colon(&tokens[idx - 1].0)));
                        let unquoted_attached = idx > range_start
                            && (is_colon_adjacent(text, &tokens[idx - 1], t)
                                || (glued_or_cont && colon_with_known_or_list)
                                || glued_after_closed_val
                                || glued_mid_action_val
                                || (colon_with_known_or_list
                                    && (!first_item_is_known_action(&t.0)
                                        || ends_with_action_colon(&t.0)
                                        || glued_to_next
                                        || (has_unbalanced_escaped_quote_before_delim(
                                            &t.0, q_char,
                                        ) && (!t.4
                                            || action::parse_actions(
                                                &unescape_quoted_like_lexer(&t.0),
                                            )
                                            .is_err())))));
                        attached_before[rel] = unquoted_attached;
                        unquoted_attached
                    }
                    RawActState::Outside => false,
                };
                if attached {
                    advance_raw_action_state(&mut state, t.2, t.3, idx, &mut prev_ch);
                    if let RawActState::InQuote { q, opener_tok, .. } = state {
                        if q == '\'' {
                            last_sq = Some(opener_tok);
                        } else if q == '"' {
                            last_dq = Some(opener_tok);
                        }
                    }
                } else {
                    state = RawActState::Outside;
                    prev_ch = None;
                }
                continue;
            }

            // Unquoted token.
            let trimmed = t.0.trim();
            let s = summarize_action_slice(&t.0, None);
            let is_known_act_tok = first_item_is_known_action(&t.0)
                || s.has_known_non_chain
                || (in_chain && s.has_chain);
            let starts_comma = trimmed.starts_with(',');
            let opens_sq = token_leaves_quote_open(&t.0, '\'');
            let opens_dq = token_leaves_quote_open(&t.0, '"');

            let mut reset_for_multi_starter = false;
            if let RawActState::InQuote {
                q, in_comma_list, ..
            } = state
            {
                // If an earlier single-item decoy left `q` open (e.g. `msg:'a`),
                // any multi-item action starter (`id:100,...,msg:` / `msg:'x` /
                // `msg:"x`) that does not cleanly close `q` starts a fresh
                // action list. When the active quote itself belongs to a
                // multi-item comma list (`in_comma_list`), only reset on the
                // same quote so opposite-quote decoys inside `msg:'...'` cannot
                // hijack the enclosing quote.
                let opens_matching = !in_comma_list || if q == '\'' { opens_sq } else { opens_dq };
                if opens_matching
                    && first_item_is_known_action(&t.0)
                    && t.0.contains(',')
                    && !token_closes_earlier_quote(&t.0, q)
                {
                    reset_for_multi_starter = true;
                    active_before[rel] = None;
                }
            }

            match state {
                RawActState::InQuote { .. } if !reset_for_multi_starter => {
                    advance_raw_action_state(&mut state, t.2, t.3, idx, &mut prev_ch);
                }
                RawActState::Unquoted {
                    ended_comma,
                    ended_colon,
                    is_action_seq,
                    just_closed_val,
                    in_comma_list,
                    ..
                } if !reset_for_multi_starter
                    && (ended_comma
                        || (ended_colon && is_action_seq)
                        || (starts_comma && (is_action_seq || just_closed_val))
                        || glued_or_cont) =>
                {
                    if let RawActState::Unquoted {
                        is_action_seq: ref mut seq,
                        in_comma_list: ref mut icl,
                        has_id_or_chain: ref mut hioc,
                        has_phase: ref mut hp,
                        has_disruptive: ref mut hd,
                        ..
                    } = state
                    {
                        *seq = *seq || is_known_act_tok;
                        *hioc = *hioc || s.has_id || s.has_chain;
                        *hp = *hp || s.has_phase;
                        *hd = *hd || s.has_disruptive;
                        if starts_comma {
                            *icl = true;
                        }
                    }
                    let _ = in_comma_list;
                    advance_raw_action_state(&mut state, t.2, t.3, idx, &mut prev_ch);
                }
                _ => {
                    state = RawActState::Unquoted {
                        has_colon: false,
                        non_ws_after_colon: false,
                        seg_has_name: false,
                        seg_ended_ws: false,
                        seg_bad: false,
                        ended_comma: false,
                        ended_colon: false,
                        in_comma_list: t.0.contains(','),
                        is_action_seq: is_known_act_tok,
                        just_closed_val: false,
                        has_id_or_chain: s.has_id || s.has_chain,
                        has_phase: s.has_phase,
                        has_disruptive: s.has_disruptive,
                    };
                    prev_ch = None;
                    advance_raw_action_state(&mut state, t.2, t.3, idx, &mut prev_ch);
                }
            }

            if let RawActState::InQuote { q, opener_tok, .. } = state {
                if q == '\'' {
                    last_sq = Some(opener_tok);
                    if opens_dq && first_item_is_known_action(&t.0) && t.0.contains(',') {
                        last_dq = Some(idx);
                    }
                } else if q == '"' {
                    last_dq = Some(opener_tok);
                    if opens_sq && first_item_is_known_action(&t.0) && t.0.contains(',') {
                        last_sq = Some(idx);
                    }
                }
            } else {
                if opens_sq {
                    last_sq = Some(idx);
                }
                if opens_dq {
                    last_dq = Some(idx);
                }
            }
        }
        (
            active_before,
            attached_before,
            in_action_comma_list_before,
            prev_open_sq,
            prev_open_dq,
        )
    };

    let scan_action_candidates = |start: usize| -> bool {
        let (active_before, attached_before, in_action_comma_list_before, _, _) =
            simulate_raw_action_states(start);
        let frag_has_uncommented_chain = |slice: &str| -> bool {
            let sc = scan_raw_unquoted_actions(slice, false, 0);
            summarize_action_slice(&sc.raw, None).has_chain
        };
        let is_closing_fragment_tok = |idx: usize| -> bool {
            let (raw, oq, _, _, closed) = &tokens[idx];
            let Some(q) = *oq else {
                return false;
            };
            let q_char = q as char;
            // A quoted token immediately after `action:` (or spaced after a
            // known `action:` or an action inside an active comma-list when
            // `raw` is not a standalone known action list) whose inner slice
            // contains an unbalanced odd-backslash `\"` / `\'` before
            // `,`/`#`/EOL (e.g. `msg:"c:\dir\",...` or `msg: 'id:c:\dir\',...)`
            // is a desynced action value rather than a standalone action list.
            let in_active_comma_list = in_action_comma_list_before[idx - start];
            if matches!(q, b'"' | b'\'')
                && idx > start
                && tokens[idx - 1].1.is_none()
                && (is_colon_adjacent(text, &tokens[idx - 1], &tokens[idx])
                    || ((ends_with_known_action_colon(&tokens[idx - 1].0)
                        || (in_active_comma_list && ends_with_action_colon(&tokens[idx - 1].0)))
                        && (!*closed
                            || !first_item_is_known_action(raw)
                            || ends_with_action_colon(raw)
                            || action::parse_actions(&unescape_quoted_like_lexer(raw)).is_err())))
                && has_unbalanced_escaped_quote_before_delim(raw, q_char)
            {
                return true;
            }
            let after_cont = strip_ws_and_conts(raw);
            // A quoted token glued directly (or via `\`+LF) onto an attached
            // quoted action value (`msg:"... 'foo"',status:403` or
            // `msg: "hello 'world"',tag:'x'`) whose inner slice is empty or
            // starts with `,`/`#` is a trailing continuation fragment rather
            // than a standalone quoted action list.
            let glued_to_prev = idx > start
                && lexer::skip_line_continuations(&text[tokens[idx - 1].3..tokens[idx].2])
                    .is_empty();
            let glued_to_action_quoted_val = glued_to_prev
                && tokens[idx - 1].1.is_some()
                && (active_before[idx - 1 - start].is_some()
                    || attached_before[idx - 1 - start]
                    || (idx >= start + 2
                        && is_colon_adjacent(text, &tokens[idx - 2], &tokens[idx - 1])));
            if glued_to_action_quoted_val
                && (after_cont.is_empty()
                    || after_cont.starts_with('#')
                    || (after_cont.starts_with(',') && !frag_has_uncommented_chain(after_cont)))
            {
                return true;
            }
            let Some(ActiveQuote {
                q: active_q,
                in_comma_list,
                known_opener,
                ..
            }) = active_before[idx - start]
            else {
                return false;
            };
            // An opposite-quote token inside an unquoted `msg:'...'` or
            // `msg:"..."` value is either an embedded interior quote (e.g.
            // `msg:'see "block" here'`, `msg:'see "id:999,chain"'`) or an odd
            // quote closing the earlier `active_q` followed by `,`, `#`, or
            // EOL. Preserve genuine standalone last quoted action lists after
            // an unquoted operator (e.g. `@pm foo id:1,chain,msg:'a "id:100,...,tag:users',status:403"`).
            if active_q != q_char {
                let s = summarize_action_slice(raw, Some(q));
                // Single-pass O(N) check for an `active_q` closing an earlier
                // open quote, ignoring `active_q` embedded inside a balanced
                // escaped inner quote of `q_char` (e.g. `msg:\"a',b\"` inside
                // a standalone `"..."` list or `msg:\'a",b\'` inside `'...'`).
                // If the inner quote remains unclosed at EOF (e.g.
                // `msg:\"a,tag:x',pass`), fall back to the first clean-delim
                // `active_q` inside that unclosed inner quote.
                let closes_quote_outside_balanced_inner =
                    |tok: &str, aq: char, outer_q: char| -> Option<usize> {
                        let mut inner_q: Option<char> = None;
                        let mut first_inside_inner: Option<usize> = None;
                        let mut seg_has_name = false;
                        let mut seg_ended_ws = false;
                        let mut seg_in_colons = false;
                        let mut seg_non_ws_after_colon = false;
                        let mut seg_bad = false;
                        let mut seg_start = 0usize;
                        let mut colon_pos: Option<usize> = None;
                        let mut bs_run = 0usize;
                        let mut i = 0usize;
                        while i < tok.len() {
                            let skipped = lexer::skip_line_continuations(&tok[i..]);
                            if skipped.len() != tok.len() - i {
                                i = tok.len() - skipped.len();
                                continue;
                            }
                            let ch = tok[i..].chars().next().unwrap();
                            let next_i = i + ch.len_utf8();
                            if ch == '\\' {
                                bs_run += 1;
                                i = next_i;
                                continue;
                            }
                            let escaped = bs_run % 2 == 1;
                            bs_run = 0;
                            if let Some(iq) = inner_q {
                                if ch == iq && (iq != outer_q || escaped) {
                                    let after_iq = strip_ws_and_conts(&tok[next_i..]);
                                    if after_iq.is_empty() || after_iq.starts_with([',', '#']) {
                                        inner_q = None;
                                        first_inside_inner = None;
                                        seg_non_ws_after_colon = true;
                                        i = next_i;
                                        continue;
                                    }
                                }
                                if ch == aq && first_inside_inner.is_none() {
                                    let after = strip_ws_and_conts(&tok[next_i..]);
                                    if after.is_empty() || after.starts_with([',', '#']) {
                                        first_inside_inner = Some(next_i);
                                    }
                                }
                                i = next_i;
                                continue;
                            }
                            if ch == aq {
                                let after = lexer::skip_line_continuations(&tok[next_i..]);
                                let next = after.chars().next();
                                let is_clean_delim = next.is_none_or(|n| {
                                    lexer::is_line_terminator(n)
                                        || n.is_whitespace()
                                        || matches!(n, ',' | '#')
                                });
                                let is_action_opener = seg_in_colons
                                    && !seg_non_ws_after_colon
                                    && !seg_bad
                                    && seg_has_name
                                    && (!is_clean_delim
                                        || colon_pos.is_some_and(|cp| {
                                            seg_name_is_known_action(&tok[seg_start..cp])
                                        }));
                                if is_action_opener {
                                    return None;
                                }
                                if is_clean_delim {
                                    let after_ws = strip_ws_and_conts(&tok[next_i..]);
                                    if after_ws.is_empty() || after_ws.starts_with([',', '#']) {
                                        return Some(next_i);
                                    }
                                    return None;
                                }
                            }
                            if ch == outer_q
                                && escaped
                                && seg_in_colons
                                && !seg_non_ws_after_colon
                                && !seg_bad
                                && seg_has_name
                            {
                                let after_iq = strip_ws_and_conts(&tok[next_i..]);
                                if !(after_iq.is_empty() || after_iq.starts_with([',', '#'])) {
                                    inner_q = Some(outer_q);
                                    i = next_i;
                                    continue;
                                }
                            }
                            if ch == ',' {
                                seg_start = next_i;
                                colon_pos = None;
                            } else if ch == ':' && !seg_in_colons {
                                colon_pos = Some(i);
                            }
                            update_action_prefix_state(
                                ch,
                                &mut seg_has_name,
                                &mut seg_ended_ws,
                                &mut seg_in_colons,
                                &mut seg_non_ws_after_colon,
                                &mut seg_bad,
                            );
                            i = next_i;
                        }
                        if inner_q.is_some() {
                            first_inside_inner
                        } else {
                            None
                        }
                    };
                if let Some(end_off) = closes_quote_outside_balanced_inner(raw, active_q, q_char) {
                    // Quote-aware scan of `before_q` so commas inside an open
                    // inner quote (`msg:"a,tag:x'`) cannot masquerade as a
                    // standalone trailing `tag:x'` action item.
                    let item_ending_at_q_is_known_literal_quote = {
                        let before_q = &raw[..end_off - active_q.len_utf8()];
                        let mut item_start = 0usize;
                        let mut inner_q: Option<char> = None;
                        let mut seg_has_name = false;
                        let mut seg_ended_ws = false;
                        let mut seg_in_colons = false;
                        let mut seg_non_ws_after_colon = false;
                        let mut seg_bad = false;
                        let mut bs_run = 0usize;
                        let mut bi = 0usize;
                        while bi < before_q.len() {
                            let skipped = lexer::skip_line_continuations(&before_q[bi..]);
                            if skipped.len() != before_q.len() - bi {
                                bi = before_q.len() - skipped.len();
                                continue;
                            }
                            let ch = before_q[bi..].chars().next().unwrap();
                            let next_bi = bi + ch.len_utf8();
                            if ch == '\\' {
                                bs_run += 1;
                                bi = next_bi;
                                continue;
                            }
                            let escaped = bs_run % 2 == 1;
                            bs_run = 0;
                            if let Some(iq) = inner_q {
                                if ch == iq && (!escaped || iq == q_char) {
                                    let after_iq = strip_ws_and_conts(&before_q[next_bi..]);
                                    if after_iq.is_empty() || after_iq.starts_with(',') {
                                        inner_q = None;
                                        seg_non_ws_after_colon = true;
                                    }
                                }
                            } else if ch == ',' {
                                item_start = next_bi;
                                seg_has_name = false;
                                seg_ended_ws = false;
                                seg_in_colons = false;
                                seg_non_ws_after_colon = false;
                                seg_bad = false;
                            } else if (ch == '\'' || ch == '"')
                                && (!escaped || ch == q_char)
                                && seg_in_colons
                                && !seg_non_ws_after_colon
                                && !seg_bad
                                && seg_has_name
                            {
                                inner_q = Some(ch);
                            } else {
                                update_action_prefix_state(
                                    ch,
                                    &mut seg_has_name,
                                    &mut seg_ended_ws,
                                    &mut seg_in_colons,
                                    &mut seg_non_ws_after_colon,
                                    &mut seg_bad,
                                );
                            }
                            bi = next_bi;
                        }
                        if inner_q.is_some() {
                            false
                        } else {
                            let last_item = before_q[item_start..].trim();
                            last_item.split_once(':').is_some_and(|(k, v)| {
                                action::is_known_action_name(k.trim())
                                    && !v.is_empty()
                                    && !v.starts_with(active_q)
                            })
                        }
                    };
                    let is_standalone_last_quoted_list = matches!(q, b'"' | b'\'')
                        && idx == tokens.len() - 1
                        && *closed
                        && (!ends_with_action_colon(raw) || s.has_id || s.item_count >= 2)
                        && idx > start
                        && !glued_to_prev
                        && first_item_is_known_action(raw)
                        && item_ending_at_q_is_known_literal_quote
                        && s.has_known_non_chain;
                    if !is_standalone_last_quoted_list {
                        let after_q = strip_ws_and_conts(&raw[end_off..]);
                        if !*closed || !frag_has_uncommented_chain(after_q) {
                            return true;
                        }
                    }
                    return false;
                }
                let is_standalone_last_quoted_list = idx == tokens.len() - 1
                    && *closed
                    && (!ends_with_action_colon(raw) || s.has_id || s.item_count >= 2)
                    && idx > start
                    && !glued_to_prev
                    && first_item_is_known_action(raw)
                    && s.has_known_non_chain
                    && (!in_comma_list || s.has_id || s.item_count >= 2);
                return !is_standalone_last_quoted_list;
            }
            if !*closed || after_cont.is_empty() || after_cont.starts_with('#') {
                return true;
            }
            if after_cont.starts_with(',') {
                if ends_with_action_colon(raw) {
                    return true;
                }
                let s = summarize_action_slice(raw, Some(q));
                if !(s.has_known_non_chain || (in_chain && s.has_chain && s.item_count == 1)) {
                    return true;
                }
                if (in_comma_list || known_opener) && !frag_has_uncommented_chain(after_cont) {
                    return true;
                }
            }
            false
        };
        let last_is_standalone_quoted = tokens.len() > start
            && tokens[tokens.len() - 1].1.is_some()
            && tokens[tokens.len() - 1].4
            && !is_closing_fragment_tok(tokens.len() - 1)
            && !(tokens.len() > start + 1
                && (is_colon_adjacent(text, &tokens[tokens.len() - 2], &tokens[tokens.len() - 1])
                    || attached_before[tokens.len() - 1 - start]))
            && {
                let (raw, oq, _, _, _) = &tokens[tokens.len() - 1];
                let s = summarize_action_slice(raw, *oq);
                s.has_known_non_chain || (in_chain && s.has_chain && s.item_count == 1)
            };
        let last_tok_off = tokens.last().map_or(usize::MAX, |t| t.2);

        // Phase 1: linear O(N) left-to-right scan of unquoted action-list
        // starter tokens. Whenever a clean scan stops before EOL without
        // swallowing another starter token inside a quoted span, advance `j`
        // directly past `start_off + scan.consumed_bytes` in O(N) total time.
        // Pathological unclosed / swallowed-starter / stray-quote retries
        // consume `retry_budget`.
        let mut retry_budget = 32usize;
        let mut best_clean_single: Option<bool> = None;
        let mut best_stray_eol: Option<StrayEolCandidate> = None;
        let mut j = start;
        let encloses_multi_action_starter = |start_off: usize,
                                             quoted_spans: &[(usize, usize)],
                                             item_count: usize,
                                             after_tokens: &[RawTok]|
         -> bool {
            if item_count != 1 || quoted_spans.is_empty() {
                return false;
            }
            let span_last_commas: Vec<Option<usize>> = quoted_spans
                .iter()
                .map(|&(qs, qe)| {
                    let span_start = (start_off + qs).min(text.len());
                    let span_end = (start_off + qe).min(text.len());
                    text[span_start..span_end]
                        .rfind(',')
                        .map(|off| span_start + off)
                })
                .collect();
            after_tokens.iter().any(|t| {
                if t.1.is_some() {
                    return false;
                }
                let is_starter = first_item_is_known_action(&t.0)
                    || (in_chain
                        && t.0
                            .split(',')
                            .next()
                            .is_some_and(|n| n.trim().eq_ignore_ascii_case("chain")));
                if !is_starter {
                    return false;
                }
                // `quoted_spans` is sorted and disjoint: binary search in O(log S).
                let rel = t.2.saturating_sub(start_off);
                let pos = quoted_spans.partition_point(|&(_, qe)| qe <= rel);
                let Some(&(qs, qe)) = quoted_spans.get(pos) else {
                    return false;
                };
                if !(rel > qs && rel < qe) {
                    return false;
                }
                let last_comma = span_last_commas[pos];
                let span_end = (start_off + qe).min(text.len());
                let mut after_tok = &text[t.3.min(span_end)..span_end];
                loop {
                    after_tok = after_tok.trim_start();
                    let skipped = lexer::skip_line_continuations(after_tok);
                    if skipped.len() == after_tok.len() {
                        break;
                    }
                    after_tok = skipped;
                }
                t.0.contains(',')
                    || ((t.0.ends_with(':') || after_tok.starts_with([':', ',']))
                        && last_comma.is_some_and(|c| c >= t.2))
            })
        };
        while j < tokens.len() {
            if tokens[j].1.is_some() {
                j += 1;
                continue;
            }
            let is_starter = first_item_is_known_action(&tokens[j].0)
                || (in_chain && tokens[j].0.trim().eq_ignore_ascii_case("chain"));
            if !is_starter {
                j += 1;
                continue;
            }
            let start_off = tokens[j].2;
            let scan = scan_raw_unquoted_actions(&text[start_off..], true, start_off);
            if scan.closed_quotes && !scan.reached_eol {
                let jump_to = start_off + scan.consumed_bytes;
                let mut next_j = j + 1;
                let mut swallowed_starter = false;
                while next_j < tokens.len() && tokens[next_j].2 < jump_to {
                    if !scan.quoted_spans.is_empty()
                        && tokens[next_j].1.is_none()
                        && (first_item_is_known_action(&tokens[next_j].0)
                            || (in_chain && tokens[next_j].0.trim().eq_ignore_ascii_case("chain")))
                    {
                        swallowed_starter = true;
                    }
                    next_j += 1;
                }
                if swallowed_starter {
                    if retry_budget > 0 {
                        retry_budget -= 1;
                        j += 1;
                        continue;
                    }
                    // Budget exhausted after swallowing a real action starter:
                    // keep `j < tokens.len()` so `tail_probes` scans the real
                    // EOL action list instead of jumping past it.
                    break;
                }
                j = next_j;
                continue;
            }
            if scan.closed_quotes && !scan.bad_quote_close && scan.reached_eol {
                let s = summarize_action_slice(&scan.raw, None);
                let inside_open_known_list = active_before[j - start].is_some_and(|a| {
                    let a_rank = u8::from(a.has_phase) + u8::from(a.has_disruptive);
                    let s_rank = u8::from(s.has_phase) + u8::from(s.has_disruptive);
                    let stronger_clean_eol = scan.stray_quotes == 0
                        && (s.has_id || (in_chain && s.has_disruptive))
                        && s_rank > a_rank;
                    a.in_comma_list
                        && a.known_opener
                        && a.has_id_or_chain
                        && !scan.raw.contains(a.q)
                        && !stronger_clean_eol
                });
                if !inside_open_known_list
                    && (s.has_known_non_chain || (in_chain && s.has_chain && s.item_count == 1))
                {
                    let encloses_last_quoted = last_is_standalone_quoted
                        && last_tok_off > start_off
                        && scan.quoted_spans.iter().any(|&(qs, qe)| {
                            let rel = last_tok_off - start_off;
                            rel > qs && rel < qe
                        });
                    if !encloses_last_quoted {
                        if scan.stray_quotes == 0 {
                            // Only defer a clean single-item fragment (e.g.
                            // `@pm ... msg:'x` enclosing a multi-item action
                            // list `phase:1,id:100,deny,...,chain,tag:b'`); a
                            // clean multi-item action list (`phase:1,deny,msg:'...'`)
                            // is already a complete action list and must not be
                            // overridden by text inside its own `msg:'...'`.
                            if !encloses_multi_action_starter(
                                start_off,
                                &scan.quoted_spans,
                                s.item_count,
                                &tokens[(j + 1)..],
                            ) {
                                return s.has_chain;
                            }
                            if best_clean_single.is_none() {
                                best_clean_single = Some(s.has_chain);
                            }
                        } else {
                            let enclosed_by_best = best_stray_eol.as_ref().is_some_and(|best| {
                                start_off > best.start_off && {
                                    let rel = start_off - best.start_off;
                                    best.quoted_spans
                                        .iter()
                                        .any(|&(qs, qe)| rel > qs && rel < qe)
                                }
                            });
                            if !enclosed_by_best
                                && best_stray_eol
                                    .as_ref()
                                    .is_none_or(|best| scan.stray_quotes < best.stray_quotes)
                            {
                                best_stray_eol = Some(StrayEolCandidate {
                                    start_off,
                                    stray_quotes: scan.stray_quotes,
                                    quoted_spans: scan.quoted_spans,
                                    summary: s,
                                });
                            }
                        }
                    }
                }
            }
            if retry_budget == 0 {
                break;
            }
            retry_budget -= 1;
            j += 1;
        }
        // If pathological unclosed decoys exhausted `retry_budget`, walk left
        // across `,`/`:`-connected continuations and quoted action values in
        // O(N) so spaced tail suffixes (`...,chain, status:403`) or multi-word
        // `msg:'log pass ... t:none',status:403` values (including interior
        // contractions like `don't`) cannot mask the real EOL action list.
        if j < tokens.len() && !last_is_standalone_quoted {
            let (tail_active_before, _, _, prev_open_sq, prev_open_dq) =
                simulate_raw_action_states(j);
            let mut tail_probes = 8usize;
            let mut best_tail_clean: Option<bool> = None;
            let mut k = tokens.len();
            while k > j && tail_probes > 0 {
                k -= 1;
                // Repeatedly evaluate quote-opener jumps BEFORE stepping across
                // glued / `,` / `:` boundaries (one step per iteration) so a
                // glued closing token like `',status:403` after `"world"` never
                // steps past its own jump back to the enclosing action list.
                loop {
                    let prev_k = k;
                    let lookup = |q: char| match q {
                        '\'' => prev_open_sq[k - j],
                        '"' => prev_open_dq[k - j],
                        _ => None,
                    };
                    let active_jump = tail_active_before[k - j].and_then(|a| {
                        let aq = a.q;
                        let opener = a.opener;
                        let closes_aq = if let Some(oq_byte) = tokens[k].1 {
                            let oq_char = oq_byte as char;
                            if oq_char == aq {
                                !tokens[k].4 || {
                                    let trimmed = strip_ws_and_conts(&tokens[k].0);
                                    trimmed.is_empty() || trimmed.starts_with([',', '#'])
                                }
                            } else {
                                contains_clean_delim_quote(&tokens[k].0, aq)
                                    || tokens[k].0.contains(aq)
                            }
                        } else {
                            // Inside an active `InQuote { q: aq }`, any clean-delim `aq`
                            // (including `msg:',status:403` or `detected:'` at EOL) closes `aq`.
                            contains_clean_delim_quote(&tokens[k].0, aq)
                        };
                        closes_aq.then_some(opener)
                    });
                    let fallback_jump = if let Some(oq_byte) = tokens[k].1 {
                        let other_q = if oq_byte == b'\'' { '"' } else { '\'' };
                        let cand_other =
                            token_closes_earlier_quote(&tokens[k].0, other_q).then_some(other_q);
                        let cand_same = (!tokens[k].4 || {
                            let trimmed = strip_ws_and_conts(&tokens[k].0);
                            trimmed.is_empty() || trimmed.starts_with([',', '#'])
                        })
                        .then_some(oq_byte as char);
                        [cand_other, cand_same]
                            .into_iter()
                            .flatten()
                            .filter_map(lookup)
                            .max()
                    } else {
                        [
                            token_closes_earlier_quote(&tokens[k].0, '\'').then_some('\''),
                            token_closes_earlier_quote(&tokens[k].0, '"').then_some('"'),
                        ]
                        .into_iter()
                        .flatten()
                        .filter_map(lookup)
                        .max()
                    };
                    if let Some(open_k) = active_jump.or(fallback_jump) {
                        if open_k < k {
                            k = open_k;
                            continue;
                        }
                    }
                    if k > j {
                        let prev_glued =
                            lexer::skip_line_continuations(&text[tokens[k - 1].3..tokens[k].2])
                                .is_empty();
                        if prev_glued
                            || (tokens[k - 1].1.is_none()
                                && (tokens[k - 1].0.ends_with(',')
                                    || tokens[k - 1].0.ends_with(':')
                                    || (tokens[k].1.is_none()
                                        && (tokens[k].0.starts_with(',')
                                            || tokens[k].0.starts_with(':')))))
                        {
                            k -= 1;
                        } else if tokens[k].1.is_none()
                            && tokens[k].0.starts_with(',')
                            && tokens[k - 1].1.is_some()
                            && tokens[k - 1].4
                            && k >= j + 2
                            && tokens[k - 2].1.is_none()
                            && (tokens[k - 2].0.ends_with(':')
                                || lexer::skip_line_continuations(
                                    &text[tokens[k - 2].3..tokens[k - 1].2],
                                )
                                .is_empty())
                        {
                            k -= 2;
                        }
                    }
                    if k == prev_k {
                        break;
                    }
                }
                if tokens[k].1.is_some() {
                    continue;
                }
                let is_starter = first_item_is_known_action(&tokens[k].0)
                    || (in_chain && tokens[k].0.trim().eq_ignore_ascii_case("chain"));
                if !is_starter {
                    if best_tail_clean.is_some() {
                        break;
                    }
                    continue;
                }
                tail_probes -= 1;
                let start_off = tokens[k].2;
                let scan = scan_raw_unquoted_actions(&text[start_off..], true, start_off);
                if scan.closed_quotes && !scan.bad_quote_close && scan.reached_eol {
                    let s = summarize_action_slice(&scan.raw, None);
                    let inside_open_known_list = tail_active_before[k - j].is_some_and(|a| {
                        let a_rank = u8::from(a.has_phase) + u8::from(a.has_disruptive);
                        let s_rank = u8::from(s.has_phase) + u8::from(s.has_disruptive);
                        let stronger_clean_eol = scan.stray_quotes == 0
                            && (s.has_id || (in_chain && s.has_disruptive))
                            && s_rank > a_rank;
                        a.in_comma_list
                            && a.known_opener
                            && a.has_id_or_chain
                            && !scan.raw.contains(a.q)
                            && !stronger_clean_eol
                    });
                    if !inside_open_known_list
                        && (s.has_known_non_chain || (in_chain && s.has_chain && s.item_count == 1))
                    {
                        if scan.stray_quotes == 0 {
                            if encloses_multi_action_starter(
                                start_off,
                                &scan.quoted_spans,
                                s.item_count,
                                &tokens[(k + 1)..],
                            ) {
                                if best_clean_single.is_none() {
                                    best_clean_single = Some(s.has_chain);
                                }
                                continue;
                            }
                            best_tail_clean = Some(s.has_chain);
                            if s.has_chain || s.has_id {
                                return s.has_chain;
                            }
                            continue;
                        }
                        if best_stray_eol
                            .as_ref()
                            .is_none_or(|best| scan.stray_quotes < best.stray_quotes)
                        {
                            best_stray_eol = Some(StrayEolCandidate {
                                start_off,
                                stray_quotes: scan.stray_quotes,
                                quoted_spans: scan.quoted_spans,
                                summary: s,
                            });
                        }
                    }
                } else if best_tail_clean.is_some() {
                    break;
                }
            }
            if let Some(has_chain) = best_tail_clean {
                return has_chain;
            }
        }
        if let Some(best) = &best_stray_eol {
            if !last_is_standalone_quoted && (best.summary.has_id || best.summary.item_count >= 2) {
                return best.summary.has_chain;
            }
        }
        if let Some(has_chain) = best_clean_single {
            return has_chain;
        }
        if let Some(best) = best_stray_eol {
            if !last_is_standalone_quoted {
                return best.summary.has_chain;
            }
        }

        // Phase 2: fallback right-to-left O(N) scan over Pass-1 tokens for
        // standalone quoted action lists (`"id:100,phase:2,deny,chain"`) and
        // malformed/unclosed unquoted tails. Every evaluated group covers a
        // disjoint `[group_start, group_end)` slice so total work is strictly
        // linear in `tokens.len()`.
        let mut saw_bare_chain = false;
        let mut fallback_unbalanced_chain: Option<bool> = None;
        let mut idx = tokens.len();
        let mut group_end = tokens.len();
        while idx > start {
            idx -= 1;
            let (raw, outer_quote, _, _, _) = &tokens[idx];
            if outer_quote.is_some() {
                if is_closing_fragment_tok(idx) {
                    continue;
                }
                let attached_to_colon = idx > start
                    && (is_colon_adjacent(text, &tokens[idx - 1], &tokens[idx])
                        || attached_before[idx - start]);
                if !attached_to_colon {
                    let s = summarize_action_slice(raw, *outer_quote);
                    if s.has_known_non_chain {
                        return s.has_chain;
                    }
                    if in_chain && s.has_chain && s.item_count == 1 {
                        saw_bare_chain = true;
                    }
                    group_end = idx;
                    continue;
                }
            }

            let mut group_start = idx;
            if let Some(a) = active_before[group_start - start] {
                if a.opener >= start && a.opener < group_start {
                    group_start = a.opener;
                }
            }
            while group_start > start {
                if let Some(a) = active_before[group_start - start] {
                    if a.opener >= start && a.opener < group_start {
                        group_start = a.opener;
                        continue;
                    }
                }
                let prev = &tokens[group_start - 1];
                let cur = &tokens[group_start];
                let glued_or_cont = lexer::skip_line_continuations(&text[prev.3..cur.2]).is_empty();
                let joins = if active_before[group_start - start].is_some() {
                    true
                } else if prev.1.is_none() && cur.1.is_none() {
                    glued_or_cont
                        || prev.0.ends_with(',')
                        || prev.0.ends_with(':')
                        || cur.0.starts_with(',')
                } else if prev.1.is_some()
                    && cur.1.is_none()
                    && (glued_or_cont || cur.0.starts_with(','))
                {
                    active_before[group_start - 1 - start].is_some()
                        || attached_before[group_start - 1 - start]
                        || (group_start >= start + 2
                            && is_colon_adjacent(text, &tokens[group_start - 2], prev))
                } else if cur.1.is_some() {
                    is_colon_adjacent(text, prev, cur) || attached_before[group_start - start]
                } else {
                    false
                };
                if !joins {
                    break;
                }
                group_start -= 1;
            }

            if let Some((cand_raw, cand_quote, _)) = extract_candidate(
                text,
                &tokens,
                group_start,
                group_end,
                &active_before,
                &attached_before,
                start,
            ) {
                let s = summarize_action_slice(&cand_raw, cand_quote);
                if s.has_known_non_chain {
                    let bad_unquoted = cand_quote.is_none()
                        && (cand_raw.bytes().filter(|&b| b == b'\'').count() % 2 == 1
                            || cand_raw.bytes().filter(|&b| b == b'"').count() % 2 == 1
                            || (cand_raw.contains(['\'', '"']) && {
                                let sc = scan_raw_unquoted_actions(&cand_raw, false, 0);
                                !sc.closed_quotes || sc.bad_quote_close
                            }));
                    if bad_unquoted {
                        fallback_unbalanced_chain.get_or_insert(s.has_chain);
                    } else {
                        return s.has_chain;
                    }
                } else if in_chain && s.has_chain && s.item_count == 1 {
                    saw_bare_chain = true;
                }
            }
            group_end = group_start;
            idx = group_start;
        }
        fallback_unbalanced_chain.unwrap_or(saw_bare_chain)
    };

    match classify_unquoted_operator(&tokens[op_idx].0) {
        UnquotedOperatorArity::KnownNoArg => {
            // Known no-argument operator (`@geoLookup`, `@detectSQLi`, etc.):
            // actions are strictly `tokens[op_idx + 1]`.
            eval_exact_action_at(op_idx + 1)
        }
        UnquotedOperatorArity::KnownWithArg => {
            // Known operand-requiring operator: actions sit after at least one
            // operand word (`idx >= op_idx + 2`).
            scan_action_candidates(op_idx + 2)
        }
        UnquotedOperatorArity::Unknown => {
            // Unknown unquoted operator (`@badop` or bare regex): may take zero
            // or more operand tokens before the action list (`idx >= op_idx + 1`).
            scan_action_candidates(op_idx + 1)
        }
    }
}

/// The phase ModSecurity assigns when a rule does not name one.
const DEFAULT_PHASE: u8 = 2;

/// Effective phase named by a `phase:` action (last-wins, matching
/// `merge_default_actions`), if any.
/// A `SecRuleUpdateActionById` selector: an id, or a range `a-b` (as
/// Coraza, and as v3's `SecRuleRemoveById` reads one), and whether the
/// token was exactly that. Anything else after a leading number (`100:1`)
/// is read as that number, as v3's `std::stod` reads it; no leading number,
/// `None`.
fn update_selector(token: &str) -> Option<(RuleIdSelector, bool)> {
    if let Some((start, end)) = token.split_once('-') {
        if let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) {
            if start <= end {
                return Some((RuleIdSelector::Range(start, end), true));
            }
        }
    }
    let digits = &token[..token
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(token.len())];
    let id = digits.parse::<u64>().ok()?;
    Some((RuleIdSelector::Single(id), digits.len() == token.len()))
}

fn phase_of(actions: &[Action]) -> Option<u8> {
    actions.iter().rev().find_map(|a| match a {
        Action::Metadata(MetadataAction::Phase(p)) => Some(*p),
        _ => None,
    })
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether `new` supersedes `old`, so that `old` must be dropped when both are
/// present.
///
/// Actions that may legitimately repeat (transformations, `setvar`, `tag`,
/// `ctl`, `initcol`, ...) never supersede anything. Single-valued actions
/// supersede an earlier action of the same kind; `log`/`nolog` and
/// `auditlog`/`noauditlog` are opposites of one switch and supersede each other.
fn action_supersedes(new: &Action, old: &Action) -> bool {
    match (new, old) {
        (Action::Disruptive(_), Action::Disruptive(_)) => true,
        (Action::Flow(a), Action::Flow(b)) => {
            std::mem::discriminant(a) == std::mem::discriminant(b)
        }
        (Action::Metadata(a), Action::Metadata(b)) => {
            // `tag` accumulates; the rest are single-valued.
            !matches!(a, MetadataAction::Tag(_))
                && std::mem::discriminant(a) == std::mem::discriminant(b)
        }
        (Action::Logging(a), Action::Logging(b)) => {
            let group = |l: &LoggingAction| match l {
                LoggingAction::Log | LoggingAction::NoLog => Some(0),
                LoggingAction::AuditLog | LoggingAction::NoAuditLog => Some(1),
                LoggingAction::SanitiseMatched | LoggingAction::SanitizeMatched => Some(2),
                _ => None,
            };
            matches!((group(a), group(b)), (Some(x), Some(y)) if x == y)
        }
        (Action::Data(DataAction::Capture), Action::Data(DataAction::Capture)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_rule() {
        let mut parser = Parser::new();
        parser
            .parse(r#"SecRule REQUEST_URI "@contains /admin" "id:1,deny,status:403""#)
            .unwrap();

        assert_eq!(parser.directives.len(), 1);
        match &parser.directives[0] {
            Directive::SecRule(rule) => {
                assert_eq!(rule.variables.len(), 1);
                assert_eq!(rule.variables[0].name, VariableName::RequestUri);
            }
            _ => panic!("expected SecRule"),
        }
    }

    #[test]
    fn test_parse_secruleengine() {
        let mut parser = Parser::new();
        parser.parse("SecRuleEngine On").unwrap();

        assert_eq!(parser.directives.len(), 1);
        match &parser.directives[0] {
            Directive::SecRuleEngine(mode) => {
                assert_eq!(*mode, RuleEngineMode::On);
            }
            _ => panic!("expected SecRuleEngine"),
        }
    }

    #[test]
    fn test_relative_include_glob_resolves() {
        // `Include rules/*.conf` must resolve relative to the including file,
        // not the process CWD.
        let dir = wafi_common::scratch::Scratch::dir("wafi-modsec-test");
        let sub = dir.path().join("rules");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(
            sub.join("a.conf"),
            r#"SecRule REQUEST_URI "@contains /a" "id:101,phase:1,deny""#,
        )
        .unwrap();
        std::fs::write(
            sub.join("b.conf"),
            r#"SecRule REQUEST_URI "@contains /b" "id:102,phase:1,deny""#,
        )
        .unwrap();
        let entry = dir.path().join("entry.conf");
        std::fs::write(&entry, "Include rules/*.conf\n").unwrap();

        let mut parser = Parser::new();
        parser.parse_file(&entry).unwrap();
        let secrules = parser
            .directives
            .iter()
            .filter(|d| matches!(d, Directive::SecRule(_)))
            .count();
        assert_eq!(secrules, 2, "both included rule files should be parsed");
    }

    #[test]
    fn test_pmfromfile_relative_path_resolves() {
        // `@pmFromFile patterns.data` must resolve next to the rule file.
        let dir = wafi_common::scratch::Scratch::dir("wafi-modsec-test");
        std::fs::write(dir.path().join("patterns.data"), "evilword\n").unwrap();
        let conf = dir.path().join("rules.conf");
        std::fs::write(
            &conf,
            r#"SecRule ARGS "@pmFromFile patterns.data" "id:201,phase:1,deny""#,
        )
        .unwrap();

        let mut parser = Parser::new();
        parser.parse_file(&conf).unwrap();
        match &parser.directives[0] {
            Directive::SecRule(rule) => {
                let arg = &rule.operator.argument;
                let p = std::path::Path::new(arg);
                assert!(
                    p.is_absolute(),
                    "data path should be resolved to absolute: {arg}"
                );
                assert!(p.exists(), "resolved data path should exist: {arg}");
            }
            _ => panic!("expected SecRule"),
        }
    }

    #[test]
    fn test_normalise_path_transformation_alias() {
        // CRS uses the British spelling t:normalisePath; it must compile.
        let rs = crate::engine::CompiledRuleset::from_string(
            r#"SecRule REQUEST_URI "@contains /etc" "id:301,phase:1,t:normalisePath,deny""#,
        );
        assert!(
            rs.is_ok(),
            "normalisePath must be recognized: {:?}",
            rs.err()
        );
    }
}
