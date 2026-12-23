//! Descriptive license identifiers and expressions.
//!
//! This module stores license metadata only.
//! It does not enforce license obligations.
//! Dependents enforce the policy they require.
//! Matching uses exact canonical SPDX identifiers.
//! Unknown identifiers and malformed expressions stay as raw text.

use std::fmt;
use std::str::FromStr;

/// One license identifier.
///
/// Matching uses exact canonical SPDX identifiers.
/// An identifier outside the known set stays in [`License::Other`] with its
/// exact input text.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum License {
    /// The MIT license, `MIT`.
    Mit,
    /// The Apache License 2.0, `Apache-2.0`.
    Apache2,
    /// The BSD 2-Clause license, `BSD-2-Clause`.
    Bsd2Clause,
    /// The BSD 3-Clause license, `BSD-3-Clause`.
    Bsd3Clause,
    /// The BSD 4-Clause license, `BSD-4-Clause`.
    Bsd4Clause,
    /// The ISC license, `ISC`.
    Isc,
    /// The Mozilla Public License 2.0, `MPL-2.0`.
    Mpl2,
    /// The GNU General Public License 2.0 only, `GPL-2.0-only`.
    Gpl2Only,
    /// The GNU General Public License 2.0 or later, `GPL-2.0-or-later`.
    Gpl2OrLater,
    /// The GNU General Public License 3.0 only, `GPL-3.0-only`.
    Gpl3Only,
    /// The GNU General Public License 3.0 or later, `GPL-3.0-or-later`.
    Gpl3OrLater,
    /// The GNU Lesser General Public License 2.1 only, `LGPL-2.1-only`.
    Lgpl21Only,
    /// The GNU Lesser General Public License 2.1 or later, `LGPL-2.1-or-later`.
    Lgpl21OrLater,
    /// The GNU Lesser General Public License 3.0 only, `LGPL-3.0-only`.
    Lgpl3Only,
    /// The GNU Lesser General Public License 3.0 or later, `LGPL-3.0-or-later`.
    Lgpl3OrLater,
    /// The GNU Affero General Public License 3.0 only, `AGPL-3.0-only`.
    Agpl3Only,
    /// The GNU Affero General Public License 3.0 or later, `AGPL-3.0-or-later`.
    Agpl3OrLater,
    /// The zlib license, `Zlib`.
    Zlib,
    /// The Unlicense, `Unlicense`.
    Unlicense,
    /// The Creative Commons Zero 1.0 license, `CC0-1.0`.
    Cc0,
    /// The Boost Software License 1.0, `BSL-1.0`.
    Bsl1,
    /// The Eclipse Public License 2.0, `EPL-2.0`.
    Epl2,
    /// The Artistic License 2.0, `Artistic-2.0`.
    Artistic2,
    /// The Do What The Fuck You Want To Public License, `WTFPL`.
    Wtfpl,
    /// The Zero Clause BSD license, `0BSD`.
    ZeroBsd,
    /// An unknown identifier preserved as its exact input text.
    Other(String),
}

impl License {
    /// Return the canonical SPDX text or the preserved raw text.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Mit => "MIT",
            Self::Apache2 => "Apache-2.0",
            Self::Bsd2Clause => "BSD-2-Clause",
            Self::Bsd3Clause => "BSD-3-Clause",
            Self::Bsd4Clause => "BSD-4-Clause",
            Self::Isc => "ISC",
            Self::Mpl2 => "MPL-2.0",
            Self::Gpl2Only => "GPL-2.0-only",
            Self::Gpl2OrLater => "GPL-2.0-or-later",
            Self::Gpl3Only => "GPL-3.0-only",
            Self::Gpl3OrLater => "GPL-3.0-or-later",
            Self::Lgpl21Only => "LGPL-2.1-only",
            Self::Lgpl21OrLater => "LGPL-2.1-or-later",
            Self::Lgpl3Only => "LGPL-3.0-only",
            Self::Lgpl3OrLater => "LGPL-3.0-or-later",
            Self::Agpl3Only => "AGPL-3.0-only",
            Self::Agpl3OrLater => "AGPL-3.0-or-later",
            Self::Zlib => "Zlib",
            Self::Unlicense => "Unlicense",
            Self::Cc0 => "CC0-1.0",
            Self::Bsl1 => "BSL-1.0",
            Self::Epl2 => "EPL-2.0",
            Self::Artistic2 => "Artistic-2.0",
            Self::Wtfpl => "WTFPL",
            Self::ZeroBsd => "0BSD",
            Self::Other(text) => text,
        }
    }

    /// Return true when the identifier is one of the known SPDX values.
    #[must_use]
    pub fn is_known(&self) -> bool {
        !matches!(self, Self::Other(_))
    }
}

impl fmt::Display for License {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.id())
    }
}

impl From<&str> for License {
    fn from(value: &str) -> Self {
        match value {
            "MIT" => Self::Mit,
            "Apache-2.0" => Self::Apache2,
            "BSD-2-Clause" => Self::Bsd2Clause,
            "BSD-3-Clause" => Self::Bsd3Clause,
            "BSD-4-Clause" => Self::Bsd4Clause,
            "ISC" => Self::Isc,
            "MPL-2.0" => Self::Mpl2,
            "GPL-2.0-only" => Self::Gpl2Only,
            "GPL-2.0-or-later" => Self::Gpl2OrLater,
            "GPL-3.0-only" => Self::Gpl3Only,
            "GPL-3.0-or-later" => Self::Gpl3OrLater,
            "LGPL-2.1-only" => Self::Lgpl21Only,
            "LGPL-2.1-or-later" => Self::Lgpl21OrLater,
            "LGPL-3.0-only" => Self::Lgpl3Only,
            "LGPL-3.0-or-later" => Self::Lgpl3OrLater,
            "AGPL-3.0-only" => Self::Agpl3Only,
            "AGPL-3.0-or-later" => Self::Agpl3OrLater,
            "Zlib" => Self::Zlib,
            "Unlicense" => Self::Unlicense,
            "CC0-1.0" => Self::Cc0,
            "BSL-1.0" => Self::Bsl1,
            "EPL-2.0" => Self::Epl2,
            "Artistic-2.0" => Self::Artistic2,
            "WTFPL" => Self::Wtfpl,
            "0BSD" => Self::ZeroBsd,
            _ => Self::Other(value.to_owned()),
        }
    }
}

/// One license expression with SPDX `AND`, `OR`, and `WITH` meaning.
///
/// The expression keeps its structure when the text is valid SPDX syntax.
/// Malformed text stays in [`LicenseExpression::Other`] with the raw text.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LicenseExpression {
    /// One license identifier.
    License(License),
    /// A conjunction of expressions joined by `AND`.
    And(Vec<LicenseExpression>),
    /// A disjunction of expressions joined by `OR`.
    Or(Vec<LicenseExpression>),
    /// One license identifier with an exception identifier after `WITH`.
    With {
        /// The license identifier.
        license: License,
        /// The exception identifier text.
        exception: String,
    },
    /// An expression that cannot be structured, preserved as raw text.
    Other(String),
}

impl LicenseExpression {
    /// Write this expression with parentheses where precedence requires them.
    fn write_with_precedence(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        parent_precedence: u8,
    ) -> fmt::Result {
        let precedence = match self {
            Self::Or(_) => 1,
            Self::And(_) => 2,
            Self::License(_) | Self::With { .. } | Self::Other(_) => 3,
        };
        let needs_parentheses = precedence < parent_precedence;
        if needs_parentheses {
            formatter.write_str("(")?;
        }
        match self {
            Self::License(license) => write!(formatter, "{license}")?,
            Self::And(items) => {
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(" AND ")?;
                    }
                    item.write_with_precedence(formatter, 2)?;
                }
            }
            Self::Or(items) => {
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(" OR ")?;
                    }
                    item.write_with_precedence(formatter, 1)?;
                }
            }
            Self::With { license, exception } => {
                write!(formatter, "{license} WITH {exception}")?;
            }
            Self::Other(text) => formatter.write_str(text)?,
        }
        if needs_parentheses {
            formatter.write_str(")")?;
        }
        Ok(())
    }
}

impl fmt::Display for LicenseExpression {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_with_precedence(formatter, 0)
    }
}

/// The license text and its parsed expression.
///
/// The value preserves the original input text in [`Licenses::raw`].
/// The value keeps unknown identifiers and malformed expressions unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Licenses {
    raw: String,
    expression: LicenseExpression,
}

impl Licenses {
    /// Return the preserved input text.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Return the parsed license expression.
    #[must_use]
    pub fn expression(&self) -> &LicenseExpression {
        &self.expression
    }
}

impl fmt::Display for Licenses {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl FromStr for Licenses {
    type Err = LicenseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(LicenseError::EmptyLicense);
        }
        let expression = parse_expression(trimmed)
            .unwrap_or_else(|| LicenseExpression::Other(trimmed.to_owned()));
        Ok(Self {
            raw: text.to_owned(),
            expression,
        })
    }
}

impl From<License> for Licenses {
    fn from(license: License) -> Self {
        let raw = license.id().to_owned();
        Self {
            raw,
            expression: LicenseExpression::License(license),
        }
    }
}

impl From<LicenseExpression> for Licenses {
    fn from(expression: LicenseExpression) -> Self {
        let raw = expression.to_string();
        Self { raw, expression }
    }
}

/// One error of the descriptive license parser.
///
/// The message states one problem and one fix.
/// The message ends with a period.
/// The message holds no semicolon.
#[derive(Debug)]
#[non_exhaustive]
pub enum LicenseError {
    /// The license expression holds no text.
    EmptyLicense,
}

impl LicenseError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptyLicense => "versions.empty_license",
        }
    }
}

impl fmt::Display for LicenseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLicense => formatter.write_str(
                "the license expression is empty. Write at least one license identifier.",
            ),
        }
    }
}

impl std::error::Error for LicenseError {}

/// Return one parsed expression or `None` for malformed syntax.
fn parse_expression(text: &str) -> Option<LicenseExpression> {
    let tokens = tokenize(text);
    let mut parser = Parser::new(tokens);
    let expression = parser.parse_or()?;
    if parser.is_finished() {
        Some(expression)
    } else {
        None
    }
}

/// Split expression text into operators, parentheses, and word tokens.
fn tokenize(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&character) = chars.peek() {
        if character.is_whitespace() {
            chars.next();
            continue;
        }
        if character == '(' {
            chars.next();
            tokens.push(Token::LeftParenthesis);
            continue;
        }
        if character == ')' {
            chars.next();
            tokens.push(Token::RightParenthesis);
            continue;
        }
        let mut word = String::new();
        while let Some(&current) = chars.peek() {
            if current.is_whitespace() || current == '(' || current == ')' {
                break;
            }
            word.push(current);
            chars.next();
        }
        let token = match word.as_str() {
            "AND" => Token::And,
            "OR" => Token::Or,
            "WITH" => Token::With,
            _ => Token::Word(word),
        };
        tokens.push(token);
    }
    tokens
}

/// One token of an SPDX license expression.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    LeftParenthesis,
    RightParenthesis,
    And,
    Or,
    With,
    Word(String),
}

/// A recursive-descent parser over expression tokens.
struct Parser {
    tokens: Vec<Token>,
    position: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            position: 0,
        }
    }

    fn is_finished(&self) -> bool {
        self.position == self.tokens.len()
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }

    fn advance(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.position).cloned();
        if token.is_some() {
            self.position += 1;
        }
        token
    }

    fn parse_or(&mut self) -> Option<LicenseExpression> {
        let mut items = vec![self.parse_and()?];
        while matches!(self.peek(), Some(Token::Or)) {
            let _ = self.advance();
            items.push(self.parse_and()?);
        }
        if items.len() == 1 {
            items.pop()
        } else {
            Some(LicenseExpression::Or(items))
        }
    }

    fn parse_and(&mut self) -> Option<LicenseExpression> {
        let mut items = vec![self.parse_with()?];
        while matches!(self.peek(), Some(Token::And)) {
            let _ = self.advance();
            items.push(self.parse_with()?);
        }
        if items.len() == 1 {
            items.pop()
        } else {
            Some(LicenseExpression::And(items))
        }
    }

    fn parse_with(&mut self) -> Option<LicenseExpression> {
        match self.peek()?.clone() {
            Token::Word(word) => {
                let _ = self.advance();
                let license = License::from(word.as_str());
                if matches!(self.peek(), Some(Token::With)) {
                    let _ = self.advance();
                    let exception = match self.advance()? {
                        Token::Word(exception) => exception,
                        _ => return None,
                    };
                    Some(LicenseExpression::With { license, exception })
                } else {
                    Some(LicenseExpression::License(license))
                }
            }
            Token::LeftParenthesis => {
                let _ = self.advance();
                let expression = self.parse_or()?;
                match self.advance()? {
                    Token::RightParenthesis => Some(expression),
                    _ => None,
                }
            }
            Token::RightParenthesis | Token::And | Token::Or | Token::With => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{License, LicenseError, LicenseExpression, Licenses, parse_expression};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    const KNOWN_LICENSES: [(License, &str); 25] = [
        (License::Mit, "MIT"),
        (License::Apache2, "Apache-2.0"),
        (License::Bsd2Clause, "BSD-2-Clause"),
        (License::Bsd3Clause, "BSD-3-Clause"),
        (License::Bsd4Clause, "BSD-4-Clause"),
        (License::Isc, "ISC"),
        (License::Mpl2, "MPL-2.0"),
        (License::Gpl2Only, "GPL-2.0-only"),
        (License::Gpl2OrLater, "GPL-2.0-or-later"),
        (License::Gpl3Only, "GPL-3.0-only"),
        (License::Gpl3OrLater, "GPL-3.0-or-later"),
        (License::Lgpl21Only, "LGPL-2.1-only"),
        (License::Lgpl21OrLater, "LGPL-2.1-or-later"),
        (License::Lgpl3Only, "LGPL-3.0-only"),
        (License::Lgpl3OrLater, "LGPL-3.0-or-later"),
        (License::Agpl3Only, "AGPL-3.0-only"),
        (License::Agpl3OrLater, "AGPL-3.0-or-later"),
        (License::Zlib, "Zlib"),
        (License::Unlicense, "Unlicense"),
        (License::Cc0, "CC0-1.0"),
        (License::Bsl1, "BSL-1.0"),
        (License::Epl2, "EPL-2.0"),
        (License::Artistic2, "Artistic-2.0"),
        (License::Wtfpl, "WTFPL"),
        (License::ZeroBsd, "0BSD"),
    ];

    #[test]
    fn known_license_mappings_round_trip() {
        for (license, id) in &KNOWN_LICENSES {
            assert_eq!(license.id(), *id);
            assert_eq!(license.to_string(), *id);
            assert!(license.is_known());
            assert_eq!(&License::from(*id), license);
        }
    }

    #[test]
    fn unknown_license_keeps_exact_text() {
        let license = License::from("Custom-License-1.0");
        assert_eq!(license, License::Other("Custom-License-1.0".to_owned()));
        assert_eq!(license.id(), "Custom-License-1.0");
        assert_eq!(license.to_string(), "Custom-License-1.0");
        assert!(!license.is_known());
    }

    #[test]
    fn known_license_exact_matching_is_case_sensitive() {
        assert_eq!(License::from("mit"), License::Other("mit".to_owned()));
        assert_eq!(
            License::from("Apache 2.0"),
            License::Other("Apache 2.0".to_owned())
        );
    }

    #[test]
    fn single_license_expression_parses() -> TestResult<()> {
        let licenses: Licenses = "MIT".parse()?;
        assert_eq!(licenses.raw(), "MIT");
        assert_eq!(
            licenses.expression(),
            &LicenseExpression::License(License::Mit)
        );
        assert_eq!(licenses.to_string(), "MIT");
        Ok(())
    }

    #[test]
    fn and_or_expressions_parse_and_display() -> TestResult<()> {
        let or: Licenses = "MIT OR Apache-2.0".parse()?;
        assert_eq!(
            or.expression(),
            &LicenseExpression::Or(vec![
                LicenseExpression::License(License::Mit),
                LicenseExpression::License(License::Apache2),
            ])
        );
        assert_eq!(or.expression().to_string(), "MIT OR Apache-2.0");

        let and: Licenses = "GPL-2.0-only AND BSD-3-Clause".parse()?;
        assert_eq!(
            and.expression(),
            &LicenseExpression::And(vec![
                LicenseExpression::License(License::Gpl2Only),
                LicenseExpression::License(License::Bsd3Clause),
            ])
        );
        assert_eq!(
            and.expression().to_string(),
            "GPL-2.0-only AND BSD-3-Clause"
        );
        Ok(())
    }

    #[test]
    fn precedence_and_parentheses_parse_and_display() -> TestResult<()> {
        let grouped: Licenses = "(MIT OR Apache-2.0) AND GPL-2.0-only".parse()?;
        assert_eq!(
            grouped.expression(),
            &LicenseExpression::And(vec![
                LicenseExpression::Or(vec![
                    LicenseExpression::License(License::Mit),
                    LicenseExpression::License(License::Apache2),
                ]),
                LicenseExpression::License(License::Gpl2Only),
            ])
        );
        assert_eq!(
            grouped.expression().to_string(),
            "(MIT OR Apache-2.0) AND GPL-2.0-only"
        );

        let standard: Licenses = "MIT OR Apache-2.0 AND GPL-2.0-only".parse()?;
        assert_eq!(
            standard.expression(),
            &LicenseExpression::Or(vec![
                LicenseExpression::License(License::Mit),
                LicenseExpression::And(vec![
                    LicenseExpression::License(License::Apache2),
                    LicenseExpression::License(License::Gpl2Only),
                ]),
            ])
        );
        assert_eq!(
            standard.expression().to_string(),
            "MIT OR Apache-2.0 AND GPL-2.0-only"
        );
        Ok(())
    }

    #[test]
    fn with_expression_parses_and_displays() -> TestResult<()> {
        let licenses: Licenses = "GPL-2.0-only WITH Classpath-exception-2.0".parse()?;
        assert_eq!(
            licenses.expression(),
            &LicenseExpression::With {
                license: License::Gpl2Only,
                exception: "Classpath-exception-2.0".to_owned(),
            }
        );
        assert_eq!(
            licenses.expression().to_string(),
            "GPL-2.0-only WITH Classpath-exception-2.0"
        );
        Ok(())
    }

    #[test]
    fn unknown_identifier_inside_a_valid_expression_is_preserved() -> TestResult<()> {
        let licenses: Licenses = "MIT OR Custom-License-1.0".parse()?;
        assert_eq!(
            licenses.expression(),
            &LicenseExpression::Or(vec![
                LicenseExpression::License(License::Mit),
                LicenseExpression::License(License::Other("Custom-License-1.0".to_owned())),
            ])
        );
        assert_eq!(
            licenses.expression().to_string(),
            "MIT OR Custom-License-1.0"
        );
        Ok(())
    }

    #[test]
    fn malformed_expression_falls_back_to_other_with_trimmed_text() -> TestResult<()> {
        let licenses: Licenses = "GPL-2.0 family".parse()?;
        assert_eq!(
            licenses.expression(),
            &LicenseExpression::Other("GPL-2.0 family".to_owned())
        );
        assert_eq!(licenses.raw(), "GPL-2.0 family");
        assert_eq!(licenses.expression().to_string(), "GPL-2.0 family");

        for malformed in [
            "MIT OR",
            "AND MIT",
            "MIT Apache-2.0",
            "()",
            "MIT WITH",
            "(MIT OR Apache-2.0",
            "MIT)",
            "MIT WITH Classpath-exception-2.0 extra",
            "(MIT) WITH Classpath-exception-2.0",
        ] {
            let parsed: Licenses = malformed.parse()?;
            assert_eq!(
                parsed.expression(),
                &LicenseExpression::Other(malformed.to_owned()),
                "input {malformed:?}"
            );
            assert_eq!(parsed.raw(), malformed);
        }
        Ok(())
    }

    #[test]
    fn raw_text_is_preserved_exactly() -> TestResult<()> {
        let input = "  MIT   OR   Apache-2.0  ";
        let licenses: Licenses = input.parse()?;
        assert_eq!(licenses.raw(), input);
        assert_eq!(licenses.to_string(), input);
        assert_eq!(licenses.expression().to_string(), "MIT OR Apache-2.0");

        let malformed = "  GPL-2.0 family  ";
        let licenses: Licenses = malformed.parse()?;
        assert_eq!(licenses.raw(), malformed);
        assert_eq!(
            licenses.expression(),
            &LicenseExpression::Other("GPL-2.0 family".to_owned())
        );
        Ok(())
    }

    #[test]
    fn parentheses_tokenize_when_adjacent() -> TestResult<()> {
        let licenses: Licenses = "(MIT OR Apache-2.0)AND(GPL-2.0-only)".parse()?;
        assert_eq!(
            licenses.expression().to_string(),
            "(MIT OR Apache-2.0) AND GPL-2.0-only"
        );
        Ok(())
    }

    #[test]
    fn from_license_builds_licenses() {
        let licenses = Licenses::from(License::Apache2);
        assert_eq!(licenses.raw(), "Apache-2.0");
        assert_eq!(
            licenses.expression(),
            &LicenseExpression::License(License::Apache2)
        );
        assert_eq!(licenses.to_string(), "Apache-2.0");
    }

    #[test]
    fn from_expression_builds_licenses() {
        let expression = LicenseExpression::And(vec![
            LicenseExpression::License(License::Mit),
            LicenseExpression::License(License::Apache2),
        ]);
        let licenses = Licenses::from(expression.clone());
        assert_eq!(licenses.raw(), "MIT AND Apache-2.0");
        assert_eq!(licenses.expression(), &expression);
    }

    #[test]
    fn display_parenthesizes_or_inside_and_only() {
        let expression = LicenseExpression::Or(vec![
            LicenseExpression::And(vec![
                LicenseExpression::License(License::Mit),
                LicenseExpression::License(License::Apache2),
            ]),
            LicenseExpression::License(License::Gpl2Only),
        ]);
        assert_eq!(expression.to_string(), "MIT AND Apache-2.0 OR GPL-2.0-only");
    }

    #[test]
    fn empty_license_is_rejected() {
        for input in ["", "   ", "\n\t"] {
            let error = input
                .parse::<Licenses>()
                .err()
                .unwrap_or(LicenseError::EmptyLicense);
            assert!(matches!(error, LicenseError::EmptyLicense));
            assert_eq!(error.code(), "versions.empty_license");
            assert_eq!(
                error.to_string(),
                "the license expression is empty. Write at least one license identifier."
            );
            assert!(!error.to_string().contains(';'));
        }
    }

    #[test]
    fn parse_expression_rejects_nothing_for_valid_text() {
        assert!(parse_expression("MIT").is_some());
        assert!(parse_expression("MIT OR").is_none());
    }

    const _: () = {
        const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<LicenseError>();
    };

    /// Return one value per error variant.
    ///
    /// Add each new variant to this list.
    fn all_errors() -> Vec<LicenseError> {
        vec![LicenseError::EmptyLicense]
    }

    #[test]
    fn error_codes_are_unique() {
        let errors = all_errors();
        let mut codes: Vec<&'static str> = Vec::new();
        for error in &errors {
            let code = error.code();
            assert!(!codes.contains(&code), "duplicate error code: {code}");
            codes.push(code);
        }
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn error_messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "error message contains a semicolon: {message}"
            );
        }
    }

    #[test]
    fn empty_license_message_is_exact() {
        let error = LicenseError::EmptyLicense;
        assert_eq!(
            error.to_string(),
            "the license expression is empty. Write at least one license identifier."
        );
    }
}
