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
mod inline;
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
pub use inline::validate_inline_secrule;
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

/// Directives of ModSecurity v2, v3 and Coraza that this engine accepts and
/// ignores: each tunes something it does not have.
const IGNORED_DIRECTIVES: &[&str] = &[
    "SecAuditLogDir",
    "SecCacheTransformations",
    "SecChrootDir",
    "SecConnEngine",
    "SecConnReadStateLimit",
    "SecConnWriteStateLimit",
    "SecContentInjection",
    "SecCookieFormat",
    "SecCookieV0Separator",
    "SecDataDir",
    "SecDebugLog",
    "SecDebugLogLevel",
    "SecDisableBackendCompression",
    "SecGsbLookupDb",
    "SecGuardianLog",
    "SecHashEngine",
    "SecHashKey",
    "SecHashMethodPm",
    "SecHashMethodRx",
    "SecHashParam",
    "SecInterceptOnError",
    "SecReadStateLimit",
    "SecRemoteRules",
    "SecRemoteRulesFailAction",
    "SecRequestBodyInMemoryLimit",
    "SecRequestEncoding",
    "SecRuleInheritance",
    "SecRulePerfTime",
    "SecRuleScript",
    "SecRxPreFilter",
    "SecSensorId",
    "SecServerSignature",
    "SecStatusEngine",
    "SecStreamInBodyInspection",
    "SecStreamOutBodyInspection",
    "SecTmpDir",
    "SecUnicodeCodePage",
    "SecWriteStateLimit",
    "SecXmlExternalEntity",
];

/// What the application that loads a configuration decides about it: where
/// the files it names are, and what a directive that is the application's
/// own means. Called only while a configuration is parsed.
///
/// An application that keeps its rules somewhere other than under the
/// paths they are written with, in an archive or a staging directory,
/// resolves them here, and one with directives of its own takes them
/// instead of having the parse fail on them.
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

    /// A directive the parser does not implement, with the rest of its line.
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
                    lexer.clear_lexical_error();
                    match self.parse_directive(&name, &mut lexer) {
                        Ok(directive) => self.add_directive(directive, in_chain),
                        Err(error)
                            if self.ignore_rule_errors
                                && !lexer.had_lexical_error()
                                && (name.eq_ignore_ascii_case("SecRule")
                                    || name.eq_ignore_ascii_case("SecAction")) =>
                        {
                            if !lexer.is_at_logical_line_start() {
                                self.skip_to_end_of_line(&mut lexer);
                            }
                            if lexer.had_lexical_error() {
                                return Err(error);
                            }
                            self.leave_out_rule(
                                error,
                                lexer.read_since(start),
                                name.eq_ignore_ascii_case("SecAction"),
                                in_chain,
                            )?;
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

    /// Leave out a lexically well-formed rule that did not load
    /// (`SecIgnoreRuleCompilationErrors`, as Coraza): its chain with it, the
    /// links before it and, when it says `chain`, the links after it. Fails
    /// closed (returning `Err`) if the rule has unterminated quotes.
    fn leave_out_rule(
        &mut self,
        error: Error,
        text: &str,
        is_sec_action: bool,
        in_chain: bool,
    ) -> Result<()> {
        let Ok(declares_chain) = failed_rule_declares_chain(text, is_sec_action, in_chain) else {
            return Err(error);
        };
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
        self.dropping_chain = declares_chain;
        self.open_chain_phase = declares_chain.then_some(DEFAULT_PHASE);
        Ok(())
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
                // A mistyped name would drop the rule or setting it stands
                // for, so only a directive another engine has is skipped.
                if !IGNORED_DIRECTIVES
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(name))
                {
                    return Err(Error::parse(
                        format!("unknown directive {name}"),
                        self.location.to_string(),
                    ));
                }
                tracing::warn!(
                    directive = name,
                    location = %self.location,
                    "directive is not implemented and has no effect"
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
        Ok(self.chainable_rule(variables, operator, own))
    }

    /// A rule in the chain state the rules before it left: it takes the open
    /// chain's phase, and opens one when it says `chain`.
    fn chainable_rule(
        &mut self,
        variables: Vec<VariableSpec>,
        operator: OperatorSpec,
        own: Vec<Action>,
    ) -> Directive {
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
        if declares_chain(&own) {
            self.open_chain_phase = Some(phase);
        }
        let actions = self.merge_default_actions(own, phase);

        Directive::SecRule(SecRule {
            variables,
            operator,
            actions,
            location: self.location.clone(),
        })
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
        // In a chain (Coraza): a head that says `chain`, or a link, which
        // has no id. It is a rule with no variable, which always matches.
        // Left an action of its own, its links would be rules of their own.
        let link = self.open_chain_phase.is_some()
            && !actions
                .iter()
                .any(|a| matches!(a, Action::Metadata(MetadataAction::Id(_))));
        if link || declares_chain(&actions) {
            let always = OperatorSpec {
                negated: false,
                name: OperatorName::UnconditionalMatch,
                argument: String::new(),
            };
            return Ok(self.chainable_rule(Vec::new(), always, actions));
        }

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

fn declares_chain(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Flow(FlowAction::Chain)))
}

/// Arity of an unquoted operator token during failed-rule chain inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnquotedOperatorArity {
    KnownNoArg,
    KnownWithArg,
    Unknown,
}

/// Classify an unquoted operator token like `@contains`, `@geoLookup`, or
/// `@badop`, delegating directly to `OperatorName::requires_argument`.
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

/// Inspect a failed `SecRule`/`SecAction`'s raw logical line using [`Lexer`]
/// to decide whether it declares `chain`.
///
/// Returns `Err(())` (fail closed) whenever the line has a lexical error
/// (unterminated outer or attached quote) or an unclosed inner quote inside
/// its actions argument.
fn failed_rule_declares_chain(
    text: &str,
    is_sec_action: bool,
    in_chain: bool,
) -> std::result::Result<bool, ()> {
    struct LexedTok {
        text: String,
        is_quoted: bool,
        quote_char: Option<char>,
        start: usize,
        end: usize,
    }

    let mut sub = Lexer::new(text);
    let mut raw_tokens: Vec<LexedTok> = Vec::new();
    let mut op_idx_seen: Option<usize> = None;
    let mut expect_known_arg = false;

    loop {
        let mode = if is_sec_action {
            lexer::WordQuoteMode::ActionList
        } else if raw_tokens.is_empty() {
            lexer::WordQuoteMode::Variable
        } else if op_idx_seen.is_none() || expect_known_arg {
            lexer::WordQuoteMode::None
        } else {
            lexer::WordQuoteMode::ActionList
        };
        sub.skip_whitespace();
        let tok_start = sub.offset();
        let Some(tok) = sub.next_token_with_mode(mode) else {
            break;
        };
        let tok_end = sub.offset();
        if sub.had_lexical_error() {
            return Err(());
        }
        let (tok_text, is_quoted, quote_char) = match tok.kind {
            TokenKind::Newline | TokenKind::Comment | TokenKind::Eof => break,
            TokenKind::UnterminatedString(_) => return Err(()),
            TokenKind::QuotedString(s) => {
                let q = text[tok_start..tok_end]
                    .chars()
                    .find(|&c| c == '"' || c == '\'');
                (s, true, q)
            }
            TokenKind::Word(s) | TokenKind::Directive(s) => (s, false, None),
        };

        let idx = raw_tokens.len();
        if !is_sec_action && idx >= 1 {
            if op_idx_seen.is_none() {
                if !(idx == 1 && !is_quoted && tok_text == "!") {
                    op_idx_seen = Some(idx);
                    if !is_quoted
                        && classify_unquoted_operator(&tok_text)
                            == UnquotedOperatorArity::KnownWithArg
                    {
                        expect_known_arg = true;
                    }
                }
            } else if expect_known_arg {
                expect_known_arg = false;
            }
        }

        raw_tokens.push(LexedTok {
            text: tok_text,
            is_quoted,
            quote_char,
            start: tok_start,
            end: tok_end,
        });
    }

    if is_sec_action {
        return Ok(false);
    }

    let Some(op_idx) = op_idx_seen else {
        return Ok(false);
    };

    // Re-attach glued `Word` + `QuotedString` pairs (`msg:"bad,chain,word"`)
    // and comma-separated unquoted action fragments (`id:1, phase:1, chain`).
    let mut tokens: Vec<LexedTok> = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        if tokens.len() > op_idx + 1 {
            let merge_glued = tokens.last().is_some_and(|prev| {
                !prev.is_quoted
                    && tok.is_quoted
                    && prev.text.ends_with(':')
                    && lexer::skip_line_continuations(&text[prev.end..tok.start]).is_empty()
            });
            if merge_glued {
                let prev = tokens.last_mut().unwrap();
                let q = tok.quote_char.unwrap_or('"');
                prev.text.push(q);
                prev.text.push_str(&tok.text);
                prev.text.push(q);
                prev.end = tok.end;
                continue;
            }
            let merge_comma = tokens.last().is_some_and(|prev| {
                !prev.is_quoted
                    && !tok.is_quoted
                    && (prev.text.trim_end().ends_with(',')
                        || tok.text.trim_start().starts_with(','))
            });
            if merge_comma {
                let prev = tokens.last_mut().unwrap();
                prev.text.push(' ');
                prev.text.push_str(&tok.text);
                prev.end = tok.end;
                continue;
            }
        }
        tokens.push(tok);
    }

    let check_direct = |tok: &LexedTok| -> std::result::Result<bool, ()> {
        let scan = action::scan_actions_for_chain(&tok.text);
        if scan.unclosed_quote {
            return Err(());
        }
        Ok(scan.has_chain && (scan.has_known_non_chain || in_chain || tok.is_quoted))
    };

    let check_candidates = |start: usize| -> std::result::Result<bool, ()> {
        let mut found_chain = false;
        for tok in tokens.get(start..).unwrap_or(&[]) {
            let scan = action::scan_actions_for_chain(&tok.text);
            if scan.unclosed_quote && (scan.has_known_non_chain || scan.has_chain) {
                return Err(());
            }
            if scan.has_chain
                && (scan.has_known_non_chain
                    || (in_chain && tok.text.trim().eq_ignore_ascii_case("chain")))
            {
                found_chain = true;
            }
        }
        Ok(found_chain)
    };

    if tokens[op_idx].is_quoted {
        return match tokens.get(op_idx + 1) {
            Some(tok) => check_direct(tok),
            None => Ok(false),
        };
    }

    match classify_unquoted_operator(&tokens[op_idx].text) {
        UnquotedOperatorArity::KnownNoArg => match tokens.get(op_idx + 1) {
            Some(tok) => check_direct(tok),
            None => Ok(false),
        },
        UnquotedOperatorArity::KnownWithArg => check_candidates(op_idx + 2),
        UnquotedOperatorArity::Unknown => check_candidates(op_idx + 1),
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
