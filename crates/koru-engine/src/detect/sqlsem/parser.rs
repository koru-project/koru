//! SQL continuation parser.
//!
//! Answers one question: if this token stream were appended at a point where
//! a query expects a value, would the database accept it — and what would it
//! have added to the query? The grammar is strict where strictness tells
//! prose from SQL (operands and operators must alternate, `IS` must be
//! followed by `NULL`, a `FROM` needs a table), and lenient only about what
//! an injected fragment legitimately leaves open for the application's own
//! trailing text to close: a final quote and closing parentheses.

use super::lexer::{T, Token};

/// What the fragment would add to a query.
#[derive(Debug, Default, Clone)]
pub struct Evidence {
    /// `AND` / `OR` / `XOR` / `&&` (and `||` between conditions).
    pub logic: u32,
    /// Logic whose operands are all constants, e.g. `1 or 2`.
    pub const_logic: u32,
    pub comparisons: u32,
    /// A comparison between constants: `1=1`, `'a'='a'`, `2>1`.
    pub const_comparison: bool,
    pub arithmetic: u32,
    /// Calls to functions used to read or probe the database.
    pub sql_calls: u32,
    /// Calls that delay, read files, run commands or leak through errors.
    pub danger_calls: u32,
    pub any_calls: u32,
    pub subquery: bool,
    pub union_select: bool,
    /// A `SELECT` of bare names with no `FROM`: valid SQL, but also what
    /// the words "union select something" look like in a sentence.
    pub bare_select: bool,
    /// Keyword of a statement stacked after `;`.
    pub stacked: Option<&'static str>,
    /// `ORDER BY`, `GROUP BY`, `HAVING`, `LIMIT` appended at top level.
    pub clause: bool,
    pub into_file: bool,
    /// A system catalogue was named (`information_schema.tables`, ...).
    pub meta_table: bool,
    /// Stray `)` at top level, closing the application's parentheses.
    pub leading_closes: u32,
    /// Parentheses left open for the application's text to close.
    pub unclosed_parens: u32,
    /// The fragment ends in an unterminated string for the application's
    /// closing quote to finish.
    pub dangling_quote: bool,
}

/// What kind of operand an expression is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Number,
    Text,
    Null,
    Name,
    Call,
    Subquery,
    Truth,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Val {
    /// Built from literals only.
    konst: bool,
    kind: Kind,
}

impl Val {
    fn lit(kind: Kind) -> Self {
        Self { konst: true, kind }
    }
    fn dynamic(kind: Kind) -> Self {
        Self { konst: false, kind }
    }
}

/// How the fragment begins, which decides how much evidence is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// A literal: number, string, NULL, or a parenthesised expression.
    Literal,
    /// A name, variable or function call.
    Name,
    /// An operator, clause keyword, `)` or `;`: continues what came before.
    Continuation,
    /// A statement keyword: a complete query rather than an injected part.
    Statement,
}

/// Words that cannot be used as a name or alias. The union of what the
/// common databases reserve, which is also what keeps ordinary sentences
/// from parsing.
const RESERVED: &[&str] = &[
    "add", "all", "alter", "analyze", "and", "any", "as", "asc", "before", "between", "both", "by",
    "case", "check", "collate", "column", "constraint", "create", "cross", "database", "default",
    "delete", "desc", "describe", "distinct", "div", "do", "drop", "each", "else", "end", "escape",
    "except", "exec", "execute", "exists", "explain", "fetch", "for", "foreign", "from", "full",
    "grant", "group", "having", "if", "in", "index", "inner", "insert", "intersect", "into", "is",
    "join", "key", "leading", "left", "like", "limit", "lock", "minus", "natural", "not", "null",
    "of", "offset", "on", "only", "or", "order", "outer", "over", "primary", "procedure",
    "references", "regexp", "rename", "replace", "revoke", "right", "rlike", "select", "set", "show",
    "some", "table", "then", "to", "trailing", "trigger", "true", "false", "union", "unique",
    "update", "use", "using", "values", "when", "where", "while", "with", "xor", "ilike", "similar",
    "waitfor", "declare", "shutdown", "truncate", "top", "returning", "window", "into", "unknown",
];

/// Keywords that begin a statement.
const STATEMENT_STARTS: &[&str] = &[
    "select", "insert", "update", "delete", "drop", "create", "alter", "truncate", "exec", "execute",
    "declare", "waitfor", "shutdown", "grant", "revoke", "use", "show", "call", "begin", "backup",
    "load", "replace", "merge", "with", "explain", "describe", "pragma", "attach", "vacuum", "set",
    "handler", "copy", "rename", "kill", "print", "if", "while", "commit", "rollback", "do",
];

/// Functions that read database state or pick strings apart: the working
/// tools of an injection.
const SQL_FUNCTIONS: &[&str] = &[
    "database", "schema", "user", "current_user", "system_user", "session_user", "version",
    "db_name", "user_name", "suser_name", "suser_sname", "host_name", "object_name", "object_id",
    "col_name", "current_database", "current_schema", "current_setting", "pg_backend_pid",
    "sqlite_version", "connection_id", "last_insert_id", "row_count", "found_rows", "ascii", "ord",
    "char", "chr", "nchar", "unichar", "substr", "substring", "substring_index", "mid", "left",
    "right", "ltrim", "rtrim", "lpad", "rpad", "concat", "concat_ws", "group_concat", "string_agg",
    "listagg", "wm_concat", "length", "len", "char_length", "character_length", "octet_length",
    "bit_length", "hex", "unhex", "bin", "oct", "conv", "md5", "sha", "sha1", "sha2", "crc32",
    "to_base64", "from_base64", "encode", "decode", "compress", "uncompress", "if", "ifnull",
    "nullif", "isnull", "coalesce", "nvl", "nvl2", "iif", "greatest", "least", "elt", "field",
    "find_in_set", "instr", "locate", "position", "strcmp", "cast", "convert", "to_char",
    "to_number", "to_date", "count", "sum", "min", "max", "avg", "rand", "floor", "ceil", "round",
    "exp", "pow", "power", "abs", "sign", "mod", "lower", "upper", "lcase", "ucase", "reverse",
    "repeat", "replace", "space", "quote", "quotename", "row", "json_extract", "json_object",
    "json_array", "json_keys", "json_arrayagg", "json_objectagg", "now", "curdate", "curtime",
    "sysdate", "getdate", "unix_timestamp", "from_unixtime", "date_add", "date_sub", "datediff",
    "uuid", "typeof", "cursor_status", "is_srvrolemember", "has_dbaccess", "regexp_like",
    "regexp_substr", "regexp_replace", "xmlagg", "xmltype", "xmlelement", "sys_context", "rownum",
    "query_to_xml", "database_to_xml", "table_to_xml", "pg_table_is_visible", "string_to_array",
    "array_agg", "array_to_string", "unnest", "generate_series", "char_index", "charindex",
    "patindex", "stuff", "replicate", "isnumeric", "try_convert", "try_cast", "sql_variant_property",
];

/// Functions with a side effect an attacker wants: delay, file or network
/// access, command execution, or an error that leaks data.
const DANGER_FUNCTIONS: &[&str] = &[
    "sleep", "benchmark", "pg_sleep", "pg_sleep_for", "pg_sleep_until", "load_file", "extractvalue",
    "updatexml", "xp_cmdshell", "xp_dirtree", "xp_fileexist", "xp_regread", "xp_subdirs",
    "sp_executesql", "sp_oacreate", "sp_oamethod", "sp_configure", "sp_password", "sp_addlogin",
    "sp_addsrvrolemember", "sys_eval", "sys_exec", "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "lo_import",
    "lo_export", "openrowset", "opendatasource", "openquery", "name_const", "gtid_subset",
    "gtid_subtract", "randomblob", "load_extension", "st_latfromgeohash", "st_longfromgeohash",
    "st_pointfromgeohash", "geometrycollection", "multipoint", "polygon", "multipolygon",
    "linestring", "multilinestring", "procedure_analyse", "dblink", "dblink_connect", "master_pos_wait",
    "get_lock", "is_free_lock", "release_lock", "make_set", "export_set", "utl_http", "httpuritype",
    "dbms_xmlgen", "getxml", "ora_hash", "dbms_lock", "fn_xe_file_target_read_file", "fn_trace_gettable",
    "fn_get_audit_file", "pg_stat_file", "current_query", "query_to_xml_and_xmlschema", "writefile",
    "readfile", "fts3_tokenizer", "zeroblob",
];

/// Oracle and SQL Server package prefixes whose every member is dangerous.
const DANGER_PREFIXES: &[&str] = &["dbms_", "utl_", "ctxsys", "xp_", "sp_", "sys.", "ordsys", "mdsys", "owa_"];

/// System catalogues an injection reads to map the database.
const META_TABLES: &[&str] = &[
    "information_schema", "mysql", "performance_schema", "sys", "pg_catalog", "pg_user", "pg_shadow",
    "pg_tables", "pg_database", "pg_roles", "pg_class", "sysobjects", "syscolumns", "sysusers",
    "sysdatabases", "syslogins", "master", "msdb", "tempdb", "sqlite_master", "sqlite_schema",
    "sqlite_temp_master", "all_tables", "all_tab_columns", "all_users", "user_tables",
    "user_tab_columns", "dba_users", "dba_tables", "v$version", "v$instance", "v$database", "dual",
    "sysibm", "syscat", "rdb$relations", "msysobjects",
];

const MAX_DEPTH: u32 = 48;

/// Binding strength of binary operators, weakest first.
mod prec {
    pub const OR: u8 = 1;
    pub const XOR: u8 = 2;
    pub const AND: u8 = 3;
    pub const NOT: u8 = 4;
    pub const COMPARE: u8 = 5;
    pub const BIT_OR: u8 = 6;
    pub const BIT_AND: u8 = 7;
    pub const SHIFT: u8 = 8;
    pub const ADD: u8 = 9;
    pub const MUL: u8 = 10;
    pub const BIT_XOR: u8 = 11;
    pub const UNARY: u8 = 12;
    pub const POSTFIX: u8 = 13;
}

pub struct Parser<'a> {
    toks: &'a [Token],
    pos: usize,
    pub ev: Evidence,
    /// The quote the value sits inside, if any: a final unterminated string
    /// in that quote is what a working injection looks like.
    quote: Option<u8>,
    depth: u32,
}

type R<V> = Option<V>;

impl<'a> Parser<'a> {
    pub fn new(toks: &'a [Token], quote: Option<u8>) -> Self {
        Self { toks, pos: 0, ev: Evidence::default(), quote, depth: 0 }
    }

    fn peek(&self) -> Option<&'a T> {
        self.toks.get(self.pos).map(|t| &t.t)
    }

    fn peek_at(&self, n: usize) -> Option<&'a T> {
        self.toks.get(self.pos + n).map(|t| &t.t)
    }

    fn word(&self) -> Option<&'a str> {
        match self.peek() {
            Some(T::Word(w)) => Some(w.as_str()),
            _ => None,
        }
    }

    fn word_at(&self, n: usize) -> Option<&'a str> {
        match self.peek_at(n) {
            Some(T::Word(w)) => Some(w.as_str()),
            _ => None,
        }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn eat_word(&mut self, w: &str) -> bool {
        if self.word() == Some(w) {
            self.pos += 1;
            return true;
        }
        false
    }

    fn eat_words(&mut self, a: &str, b: &str) -> bool {
        if self.word() == Some(a) && self.word_at(1) == Some(b) {
            self.pos += 2;
            return true;
        }
        false
    }

    fn eat(&mut self, t: &T) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            return true;
        }
        false
    }

    fn eat_op(&mut self, op: &str) -> bool {
        if matches!(self.peek(), Some(T::Op(o)) if *o == op) {
            self.pos += 1;
            return true;
        }
        false
    }

    /// `)`, or the end of input where the application's own `)` follows.
    fn close_paren(&mut self) -> R<()> {
        if self.eat(&T::RParen) {
            return Some(());
        }
        if self.at_end() {
            self.ev.unclosed_parens += 1;
            return Some(());
        }
        None
    }

    fn open_paren(&mut self) -> R<()> {
        self.eat(&T::LParen).then_some(())
    }

    // ---- expressions -----------------------------------------------------

    fn expr(&mut self, min: u8) -> R<Val> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let left = self.prefix()?;
        let out = self.infix(left, min);
        self.depth -= 1;
        out
    }

    fn logic(&mut self, left: Val, right: Val) -> Val {
        self.ev.logic += 1;
        if left.konst && right.konst {
            self.ev.const_logic += 1;
        }
        Val { konst: left.konst && right.konst, kind: Kind::Truth }
    }

    fn compare(&mut self, left: Val, right: Val) -> Val {
        self.ev.comparisons += 1;
        if left.konst && right.konst {
            self.ev.const_comparison = true;
        }
        Val { konst: left.konst && right.konst, kind: Kind::Truth }
    }

    /// Continue an expression whose left operand is already parsed.
    fn infix(&mut self, mut left: Val, min: u8) -> R<Val> {
        loop {
            let save = self.pos;
            match self.peek() {
                Some(T::Op(op)) => {
                    let (p, class) = match *op {
                        "||" => (prec::OR, 'c'),
                        "&&" => (prec::AND, 'l'),
                        "=" | "<=>" | "<>" | "!=" | "<" | ">" | "<=" | ">=" | "==" | ":=" => (prec::COMPARE, '='),
                        "|" => (prec::BIT_OR, 'a'),
                        "&" => (prec::BIT_AND, 'a'),
                        "<<" | ">>" => (prec::SHIFT, 'a'),
                        "+" | "-" => (prec::ADD, 'a'),
                        "*" | "/" | "%" => (prec::MUL, 'a'),
                        "^" => (prec::BIT_XOR, 'a'),
                        "->" | "->>" => (prec::POSTFIX, 'a'),
                        "::" => (prec::POSTFIX, ':'),
                        _ => return Some(left),
                    };
                    if p < min {
                        return Some(left);
                    }
                    self.pos += 1;
                    match class {
                        ':' => {
                            self.type_name()?;
                        }
                        '=' => {
                            // `= ANY (select ...)`
                            if matches!(self.word(), Some("any" | "all" | "some")) && self.peek_at(1) == Some(&T::LParen) {
                                self.pos += 1;
                            }
                            let right = self.expr(p + 1)?;
                            left = self.compare(left, right);
                        }
                        'l' => {
                            let right = self.expr(p + 1)?;
                            left = self.logic(left, right);
                        }
                        'c' => {
                            // `||` is OR in MySQL and concatenation elsewhere.
                            let right = self.expr(p + 1)?;
                            if left.kind == Kind::Truth || matches!(right.kind, Kind::Truth | Kind::Number) {
                                left = self.logic(left, right);
                            } else {
                                self.ev.arithmetic += 1;
                                left = Val { konst: left.konst && right.konst, kind: Kind::Text };
                            }
                        }
                        _ => {
                            let right = self.expr(p + 1)?;
                            self.ev.arithmetic += 1;
                            left = Val { konst: left.konst && right.konst, kind: Kind::Other };
                        }
                    }
                }
                Some(T::Word(w)) => {
                    let w = w.as_str();
                    let negated = w == "not";
                    let key = if negated { self.word_at(1).unwrap_or("") } else { w };
                    let p = match key {
                        "or" => prec::OR,
                        "xor" => prec::XOR,
                        "and" => prec::AND,
                        "is" | "like" | "ilike" | "rlike" | "regexp" | "glob" | "match" | "in" | "between" | "similar"
                        | "sounds" => prec::COMPARE,
                        "div" | "mod" => prec::MUL,
                        "collate" => prec::POSTFIX,
                        _ => return Some(left),
                    };
                    if p < min || (negated && !matches!(key, "like" | "ilike" | "rlike" | "regexp" | "in" | "between" | "similar" | "glob")) {
                        return Some(left);
                    }
                    self.pos += if negated { 2 } else { 1 };
                    match key {
                        "or" | "xor" | "and" => {
                            let right = self.expr(p + 1)?;
                            left = self.logic(left, right);
                        }
                        "is" => {
                            self.eat_word("not");
                            if matches!(self.word(), Some("null" | "true" | "false" | "unknown")) {
                                self.pos += 1;
                                self.ev.comparisons += 1;
                                left = Val { konst: left.konst, kind: Kind::Truth };
                                if left.konst {
                                    self.ev.const_comparison = true;
                                }
                            } else if self.eat_words("distinct", "from") {
                                let right = self.expr(p + 1)?;
                                left = self.compare(left, right);
                            } else {
                                self.pos = save;
                                return None;
                            }
                        }
                        "similar" | "sounds" => {
                            if !(self.eat_word("to") || self.eat_word("like")) {
                                return None;
                            }
                            let right = self.expr(p + 1)?;
                            left = self.compare(left, right);
                        }
                        "like" | "ilike" | "rlike" | "regexp" | "glob" | "match" => {
                            let right = self.expr(p + 1)?;
                            left = self.compare(left, right);
                            if self.eat_word("escape") {
                                self.expr(p + 1)?;
                            }
                        }
                        "in" => {
                            if self.eat_words("boolean", "mode") || self.eat_words("natural", "language") {
                                // Full-text search modifier; nothing to add.
                                self.eat_word("mode");
                            } else if self.eat(&T::LParen) {
                                let mut all_const = left.konst;
                                if matches!(self.word(), Some("select" | "with")) {
                                    self.select()?;
                                    self.ev.subquery = true;
                                    all_const = false;
                                } else {
                                    loop {
                                        all_const &= self.expr(0)?.konst;
                                        if !self.eat(&T::Comma) {
                                            break;
                                        }
                                    }
                                }
                                self.close_paren()?;
                                self.ev.comparisons += 1;
                                if all_const {
                                    self.ev.const_comparison = true;
                                }
                                left = Val { konst: all_const, kind: Kind::Truth };
                            } else {
                                // `position('a' IN x)` and friends.
                                let right = self.expr(p + 1)?;
                                left = self.compare(left, right);
                            }
                        }
                        "between" => {
                            let low = self.expr(p + 1)?;
                            if !self.eat_word("and") {
                                return None;
                            }
                            let high = self.expr(p + 1)?;
                            self.ev.comparisons += 1;
                            let k = left.konst && low.konst && high.konst;
                            if k {
                                self.ev.const_comparison = true;
                            }
                            left = Val { konst: k, kind: Kind::Truth };
                        }
                        "div" | "mod" => {
                            let right = self.expr(p + 1)?;
                            self.ev.arithmetic += 1;
                            left = Val { konst: left.konst && right.konst, kind: Kind::Other };
                        }
                        _ => {
                            // collate
                            if !matches!(self.peek(), Some(T::Word(_) | T::QuotedIdent | T::Str { closed: true, .. })) {
                                return None;
                            }
                            self.pos += 1;
                        }
                    }
                }
                _ => return Some(left),
            }
        }
    }

    fn prefix(&mut self) -> R<Val> {
        // An operator at the very end is completed by the application's own
        // text, like a dangling quote: `… union select 1,2 +`.
        if self.at_end() && self.pos > 2 {
            let after_operator = match &self.toks[self.pos - 1].t {
                T::Op(_) => true,
                T::Word(w) => matches!(w.as_str(), "and" | "or" | "xor" | "like"),
                _ => false,
            };
            if after_operator {
                return Some(Val::dynamic(Kind::Name));
            }
        }
        let tok = self.peek()?;
        match tok {
            T::Num => {
                self.pos += 1;
                Some(Val::lit(Kind::Number))
            }
            T::Str { closed, quote } => {
                if !closed {
                    // Only the very last token may be left open, and only in
                    // the quote the value itself sits in.
                    if self.pos + 1 != self.toks.len() || self.quote != Some(*quote) {
                        return None;
                    }
                    self.ev.dangling_quote = true;
                }
                self.pos += 1;
                Some(Val::lit(Kind::Text))
            }
            T::Var(name) => {
                self.pos += 1;
                if name.starts_with("@@") {
                    self.ev.sql_calls += 1;
                }
                Some(Val::dynamic(Kind::Name))
            }
            T::QuotedIdent => {
                self.pos += 1;
                self.name_tail("")
            }
            T::Op(op) if matches!(*op, "-" | "+" | "~" | "!") => {
                self.pos += 1;
                let v = self.expr(prec::UNARY)?;
                Some(Val { konst: v.konst, kind: v.kind })
            }
            T::LParen => {
                self.pos += 1;
                if matches!(self.word(), Some("select" | "with")) {
                    self.select()?;
                    self.close_paren()?;
                    self.ev.subquery = true;
                    return Some(Val::dynamic(Kind::Subquery));
                }
                let mut v = self.expr(0)?;
                while self.eat(&T::Comma) {
                    let next = self.expr(0)?;
                    v = Val { konst: v.konst && next.konst, kind: Kind::Other };
                }
                self.close_paren()?;
                Some(v)
            }
            T::Word(w) => {
                let w = w.as_str();
                match w {
                    "not" => {
                        self.pos += 1;
                        let v = self.expr(prec::NOT)?;
                        Some(Val { konst: v.konst, kind: Kind::Truth })
                    }
                    "null" | "true" | "false" => {
                        self.pos += 1;
                        Some(Val::lit(Kind::Null))
                    }
                    "exists" => {
                        self.pos += 1;
                        self.open_paren()?;
                        self.select()?;
                        self.close_paren()?;
                        self.ev.subquery = true;
                        Some(Val::dynamic(Kind::Truth))
                    }
                    "case" => {
                        self.pos += 1;
                        self.case()
                    }
                    "interval" if self.peek_at(1) != Some(&T::LParen) => {
                        self.pos += 1;
                        self.expr(prec::UNARY)?;
                        matches!(self.peek(), Some(T::Word(_))).then(|| self.pos += 1)?;
                        Some(Val::dynamic(Kind::Other))
                    }
                    "binary" | "prior" if self.peek_at(1) != Some(&T::LParen) => {
                        self.pos += 1;
                        self.expr(prec::UNARY)
                    }
                    "current_user" | "current_date" | "current_time" | "current_timestamp" | "session_user"
                    | "system_user" | "sysdate" | "localtime" | "localtimestamp" | "current_database" | "current_schema"
                        if self.peek_at(1) != Some(&T::LParen) =>
                    {
                        self.pos += 1;
                        self.ev.sql_calls += 1;
                        Some(Val::dynamic(Kind::Call))
                    }
                    _ => {
                        let callable = self.peek_at(1) == Some(&T::LParen);
                        // Structural keywords are never operands, even when
                        // a parenthesis follows.
                        let structural = matches!(
                            w,
                            "select" | "from" | "where" | "and" | "or" | "xor" | "in" | "like" | "between" | "is" | "union"
                                | "order" | "group" | "having" | "limit" | "into" | "as" | "on" | "when" | "then" | "else"
                                | "end" | "by" | "join" | "using" | "all" | "any" | "some" | "distinct"
                        );
                        if structural || (RESERVED.contains(&w) && !callable) {
                            return None;
                        }
                        self.pos += 1;
                        self.name_tail(w)
                    }
                }
            }
            _ => None,
        }
    }

    /// The rest of a dotted name, and a call's arguments if `(` follows.
    fn name_tail(&mut self, first: &'a str) -> R<Val> {
        let mut last = first;
        let mut dotted = String::new();
        if !first.is_empty() {
            dotted.push_str(first);
        }
        while self.eat(&T::Dot) {
            self.eat(&T::Dot); // `master..sysobjects`
            match self.peek() {
                Some(T::Word(w)) => {
                    last = w.as_str();
                    dotted.push('.');
                    dotted.push_str(w);
                }
                Some(T::QuotedIdent) => last = "",
                Some(T::Op(op)) if *op == "*" => {}
                _ => return None,
            }
            self.pos += 1;
        }
        if META_TABLES.contains(&first) && dotted.contains('.') {
            self.ev.meta_table = true;
        }
        if self.peek() != Some(&T::LParen) {
            return Some(Val::dynamic(Kind::Name));
        }
        self.pos += 1;
        self.ev.any_calls += 1;
        if DANGER_FUNCTIONS.contains(&last) || DANGER_PREFIXES.iter().any(|p| dotted.starts_with(p) || last.starts_with(p)) {
            self.ev.danger_calls += 1;
            self.ev.sql_calls += 1;
        } else if SQL_FUNCTIONS.contains(&last) {
            self.ev.sql_calls += 1;
        }
        self.call_args()?;
        Some(Val::dynamic(Kind::Call))
    }

    /// Arguments up to and including the closing parenthesis. Tolerates the
    /// keyword forms of the standard functions: `CAST(x AS type)`,
    /// `SUBSTRING(x FROM 1 FOR 2)`, `GROUP_CONCAT(x SEPARATOR ',')`, ...
    fn call_args(&mut self) -> R<()> {
        if self.eat(&T::RParen) {
            return Some(());
        }
        loop {
            if self.at_end() {
                self.ev.unclosed_parens += 1;
                return Some(());
            }
            let star = matches!(self.peek(), Some(T::Op(o)) if *o == "*") && matches!(self.peek_at(1), Some(T::RParen | T::Comma) | None);
            if star {
                self.pos += 1;
            } else {
                if matches!(self.word(), Some("distinct" | "all" | "both" | "leading" | "trailing")) {
                    self.pos += 1;
                }
                if matches!(self.word(), Some("select" | "with")) {
                    self.select()?;
                    self.ev.subquery = true;
                } else if self.word() != Some("from") {
                    self.expr(0)?;
                }
            }
            loop {
                if self.eat_word("as") {
                    self.type_name()?;
                } else if self.eat_word("using") {
                    matches!(self.peek(), Some(T::Word(_))).then(|| self.pos += 1)?;
                } else if self.eat_word("from") || self.eat_word("for") || self.eat_word("separator") {
                    self.expr(0)?;
                } else if self.eat_words("order", "by") {
                    self.order_list()?;
                } else {
                    break;
                }
            }
            if self.eat(&T::Comma) {
                continue;
            }
            return self.close_paren();
        }
    }

    /// `signed integer`, `char(10)`, `decimal(10,2)`, `character varying`.
    fn type_name(&mut self) -> R<()> {
        matches!(self.peek(), Some(T::Word(_))).then(|| self.pos += 1)?;
        while matches!(
            self.word(),
            Some("integer" | "int" | "varying" | "precision" | "unsigned" | "signed" | "zone" | "time" | "character" | "char" | "binary")
        ) {
            self.pos += 1;
        }
        if self.peek() == Some(&T::LParen) && matches!(self.peek_at(1), Some(T::Num | T::Word(_))) {
            self.pos += 2;
            if self.eat(&T::Comma) {
                self.eat(&T::Num).then_some(())?;
            }
            self.close_paren()?;
        }
        Some(())
    }

    fn case(&mut self) -> R<Val> {
        if self.word() != Some("when") {
            self.expr(0)?;
        }
        let mut arms = 0;
        while self.eat_word("when") {
            self.expr(0)?;
            if !self.eat_word("then") {
                return None;
            }
            self.expr(0)?;
            arms += 1;
        }
        if arms == 0 {
            return None;
        }
        if self.eat_word("else") {
            self.expr(0)?;
        }
        if !self.eat_word("end") && !self.at_end() {
            return None;
        }
        self.ev.sql_calls += 1;
        Some(Val::dynamic(Kind::Other))
    }

    // ---- SELECT ----------------------------------------------------------

    /// A query expression starting at `SELECT`, including set operations.
    fn select(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let r = self.select_inner();
        self.depth -= 1;
        r
    }

    fn select_inner(&mut self) -> R<()> {
        if !self.eat_word("select") {
            return None;
        }
        loop {
            match self.word() {
                Some(
                    "all" | "distinct" | "distinctrow" | "unique" | "sql_no_cache" | "sql_cache" | "sql_calc_found_rows"
                    | "high_priority" | "straight_join" | "sql_small_result" | "sql_big_result" | "sql_buffer_result",
                ) => self.pos += 1,
                Some("top") => {
                    self.pos += 1;
                    if self.eat(&T::LParen) {
                        self.expr(0)?;
                        self.close_paren()?;
                    } else if !self.eat(&T::Num) {
                        return None;
                    }
                    self.eat_word("percent");
                }
                _ => break,
            }
        }
        // Select list.
        let mut plain = true;
        loop {
            if self.eat_op("*") {
                plain = false;
            } else {
                plain &= self.expr(0)?.kind == Kind::Name;
                self.alias();
            }
            if !self.eat(&T::Comma) {
                break;
            }
            // `union select 1,2,` cut short: the application's text follows.
            if self.at_end() {
                break;
            }
        }
        if self.word() == Some("into") {
            self.select_into()?;
        }
        if self.eat_word("from") {
            self.table_refs()?;
        } else if plain {
            self.ev.bare_select = true;
        }
        if self.eat_word("where") {
            self.expr(0)?;
        }
        if self.eat_word("waitfor") {
            self.waitfor()?;
            self.ev.danger_calls += 1;
        }
        if self.eat_words("group", "by") {
            self.order_list()?;
            self.eat_words("with", "rollup");
        }
        if self.eat_word("having") {
            self.expr(0)?;
        }
        if self.eat_words("order", "by") {
            self.order_list()?;
        }
        self.limit()?;
        if self.eat_words("for", "update") || self.eat_words("for", "share") {
            // nothing more
        }
        if self.eat_word("procedure") {
            self.expr(0)?;
        }
        if self.word() == Some("into") {
            self.select_into()?;
        }
        if matches!(self.word(), Some("union" | "except" | "intersect" | "minus")) {
            self.pos += 1;
            if matches!(self.word(), Some("all" | "distinct")) {
                self.pos += 1;
            }
            if self.eat(&T::LParen) {
                self.select()?;
                self.close_paren()?;
            } else {
                self.select()?;
            }
            self.ev.union_select = true;
        }
        Some(())
    }

    /// An optional column or table alias.
    fn alias(&mut self) {
        if self.eat_word("as") {
            if matches!(self.peek(), Some(T::Word(_) | T::QuotedIdent | T::Str { closed: true, .. })) {
                self.pos += 1;
            }
            return;
        }
        match self.peek() {
            Some(T::Word(w)) if !RESERVED.contains(&w.as_str()) => self.pos += 1,
            Some(T::QuotedIdent) => self.pos += 1,
            _ => {}
        }
    }

    fn select_into(&mut self) -> R<()> {
        self.pos += 1; // into
        if matches!(self.word(), Some("outfile" | "dumpfile")) {
            self.pos += 1;
            matches!(self.peek(), Some(T::Str { .. })).then(|| self.pos += 1)?;
            self.ev.into_file = true;
            return Some(());
        }
        loop {
            match self.peek() {
                Some(T::Var(_) | T::QuotedIdent) => self.pos += 1,
                Some(T::Word(w)) if !RESERVED.contains(&w.as_str()) => self.pos += 1,
                _ => return None,
            }
            if !self.eat(&T::Comma) {
                return Some(());
            }
        }
    }

    fn limit(&mut self) -> R<()> {
        if self.eat_word("limit") {
            self.expr(prec::ADD)?;
            if self.eat(&T::Comma) || self.eat_word("offset") {
                self.expr(prec::ADD)?;
            }
        }
        if self.eat_word("offset") {
            self.expr(prec::ADD)?;
            if matches!(self.word(), Some("row" | "rows")) {
                self.pos += 1;
            }
        }
        Some(())
    }

    fn order_list(&mut self) -> R<()> {
        loop {
            self.expr(0)?;
            if matches!(self.word(), Some("asc" | "desc")) {
                self.pos += 1;
            }
            if self.eat_word("nulls") && !(self.eat_word("first") || self.eat_word("last")) {
                return None;
            }
            if !self.eat(&T::Comma) {
                return Some(());
            }
        }
    }

    fn table_refs(&mut self) -> R<()> {
        self.table_ref()?;
        loop {
            if self.eat(&T::Comma) {
                self.table_ref()?;
                continue;
            }
            let save = self.pos;
            self.eat_word("natural");
            if matches!(self.word(), Some("inner" | "cross" | "left" | "right" | "full")) {
                self.pos += 1;
            }
            self.eat_word("outer");
            if !self.eat_word("join") {
                self.pos = save;
                return Some(());
            }
            self.table_ref()?;
            if self.eat_word("on") {
                self.expr(0)?;
            } else if self.eat_word("using") {
                self.open_paren()?;
                self.order_list()?;
                self.close_paren()?;
            }
        }
    }

    fn table_ref(&mut self) -> R<()> {
        if self.eat(&T::LParen) {
            if matches!(self.word(), Some("select" | "with")) {
                self.select()?;
                self.ev.subquery = true;
            } else {
                self.table_refs()?;
            }
            self.close_paren()?;
            self.alias();
            return Some(());
        }
        let first = match self.peek() {
            Some(T::Word(w)) => {
                let w = w.as_str();
                // A table may be called `user` or `index`, but not `where`.
                let never = matches!(
                    w,
                    "select" | "from" | "where" | "and" | "or" | "not" | "in" | "like" | "is" | "union" | "order" | "group"
                        | "having" | "limit" | "into" | "as" | "on" | "by" | "join" | "to" | "of" | "each" | "the" | "for"
                        | "with" | "if" | "then" | "else" | "when" | "all" | "any" | "some" | "both" | "only"
                );
                if never {
                    return None;
                }
                w
            }
            Some(T::QuotedIdent | T::Var(_)) => "",
            _ => return None,
        };
        self.pos += 1;
        if META_TABLES.contains(&first) {
            self.ev.meta_table = true;
        }
        while self.eat(&T::Dot) {
            self.eat(&T::Dot);
            match self.peek() {
                Some(T::Word(w)) => {
                    if META_TABLES.contains(&w.as_str()) {
                        self.ev.meta_table = true;
                    }
                }
                Some(T::QuotedIdent) => {}
                _ => return None,
            }
            self.pos += 1;
        }
        if self.eat(&T::LParen) {
            self.call_args()?;
        }
        self.alias();
        Some(())
    }

    // ---- top level -------------------------------------------------------

    /// Try to read a query or a dangerous call starting at token `at`, for
    /// SQL that sits in the middle of a value. Returns the number of tokens
    /// it covers.
    pub fn embedded(&mut self, at: usize) -> Option<usize> {
        self.pos = at;
        if self.word() == Some("select") {
            self.select()?;
        } else {
            self.expr(prec::UNARY)?;
        }
        Some(self.pos - at)
    }

    /// Whether token `i` could start embedded SQL worth trying.
    pub fn embedded_start(toks: &[Token], i: usize) -> bool {
        match &toks[i].t {
            T::Word(w) if w == "select" => true,
            T::Word(w) => {
                matches!(toks.get(i + 1).map(|t| &t.t), Some(T::LParen))
                    && (DANGER_FUNCTIONS.contains(&w.as_str()) || DANGER_PREFIXES.iter().any(|p| w.starts_with(p)))
            }
            _ => false,
        }
    }

    /// How the token stream begins.
    pub fn classify_start(&self) -> Start {
        match self.peek() {
            Some(T::Num | T::Str { .. } | T::LParen) => Start::Literal,
            Some(T::Op(op)) if matches!(*op, "-" | "+" | "~") && matches!(self.peek_at(1), Some(T::Num | T::LParen)) => Start::Literal,
            Some(T::Op(_) | T::RParen | T::Semi) => Start::Continuation,
            Some(T::Word(w)) => {
                let w = w.as_str();
                let callable = self.peek_at(1) == Some(&T::LParen);
                if matches!(w, "null" | "true" | "false") {
                    Start::Literal
                } else if matches!(
                    w,
                    "and" | "or" | "xor" | "union" | "order" | "group" | "having" | "limit" | "like" | "in" | "is"
                        | "between" | "regexp" | "rlike" | "div" | "mod" | "into" | "procedure" | "waitfor" | "offset"
                        | "except" | "intersect" | "collate"
                ) && !(callable && matches!(w, "mod"))
                {
                    Start::Continuation
                } else if STATEMENT_STARTS.contains(&w) && !(callable && matches!(w, "if" | "replace" | "insert" | "truncate")) {
                    Start::Statement
                } else {
                    Start::Name
                }
            }
            _ => Start::Name,
        }
    }

    /// Clauses that can follow an expression at the top level of a query.
    fn clauses(&mut self) -> R<()> {
        loop {
            if self.eat_words("group", "by") {
                self.order_list()?;
                self.eat_words("with", "rollup");
                self.ev.clause = true;
            } else if self.eat_word("having") {
                self.expr(0)?;
                self.ev.clause = true;
            } else if self.pos > 0 && self.eat_word("where") {
                // The value closed the application's expression and starts
                // its own WHERE.
                self.expr(0)?;
                self.ev.logic += 1;
            } else if self.eat_words("order", "by") {
                self.order_list()?;
                self.ev.clause = true;
            } else if matches!(self.word(), Some("limit" | "offset")) {
                self.limit()?;
                self.ev.clause = true;
            } else if self.eat_word("procedure") {
                self.expr(0)?;
                self.ev.danger_calls += 1;
            } else if self.word() == Some("into") {
                self.select_into()?;
            } else if matches!(self.word(), Some("union" | "except" | "intersect" | "minus")) {
                self.pos += 1;
                if matches!(self.word(), Some("all" | "distinct")) {
                    self.pos += 1;
                }
                if self.eat(&T::LParen) {
                    self.select()?;
                    self.close_paren()?;
                } else {
                    self.select()?;
                }
                self.ev.union_select = true;
            } else if self.eat_word("waitfor") {
                self.waitfor()?;
                self.ev.danger_calls += 1;
            } else if self.eat_words("for", "update") {
            } else {
                return Some(());
            }
        }
    }

    fn waitfor(&mut self) -> R<()> {
        if !(self.eat_word("delay") || self.eat_word("time")) {
            return None;
        }
        matches!(self.peek(), Some(T::Str { .. } | T::Var(_))).then(|| self.pos += 1)
    }

    /// One statement after a `;`. Queries are parsed in full; for the rest
    /// the opening words must match the statement's shape, after which the
    /// tokens up to the next `;` are taken as its body.
    fn statement(&mut self) -> R<()> {
        let Some(w) = self.word() else {
            // An empty statement (`;` then nothing) is harmless and valid.
            return (self.at_end() || self.peek() == Some(&T::Semi)).then_some(());
        };
        if w == "select" {
            self.select()?;
            self.ev.stacked = Some("select");
            return Some(());
        }
        let name = |p: &Self, n: usize| matches!(p.peek_at(n), Some(T::Word(_) | T::QuotedIdent | T::Var(_)));
        let w1 = self.word_at(1).unwrap_or("");
        let keyword: Option<&'static str> = match w {
            "insert" | "replace" if w1 == "into" && name(self, 2) => Some("insert"),
            "update" if name(self, 1) && (self.word_at(2) == Some("set") || self.peek_at(2) == Some(&T::Dot)) => Some("update"),
            "delete" if w1 == "from" && name(self, 2) => Some("delete"),
            "drop" | "create" | "alter"
                if matches!(
                    w1,
                    "table" | "database" | "schema" | "view" | "index" | "user" | "role" | "function" | "procedure"
                        | "trigger" | "login" | "or" | "temporary" | "temp" | "extension" | "sequence" | "type"
                ) && name(self, 2) =>
            {
                Some(match w {
                    "drop" => "drop",
                    "create" => "create",
                    _ => "alter",
                })
            }
            "truncate" if (w1 == "table" && name(self, 2)) || name(self, 1) => Some("truncate"),
            "exec" | "execute" | "call"
                if matches!(self.peek_at(1), Some(T::Var(_) | T::Str { .. } | T::LParen | T::QuotedIdent))
                    || (name(self, 1)
                        && (!matches!(self.peek_at(2), Some(T::Word(_)))
                            || DANGER_PREFIXES.iter().any(|p| w1.starts_with(p)))) =>
            {
                Some("exec")
            }
            "declare" if matches!(self.peek_at(1), Some(T::Var(_))) => Some("declare"),
            "waitfor" if matches!(w1, "delay" | "time") => Some("waitfor"),
            "shutdown" => Some("shutdown"),
            "set" if matches!(self.peek_at(1), Some(T::Var(_))) || (name(self, 1) && matches!(self.peek_at(2), Some(T::Op(o)) if *o == "=")) => {
                Some("set")
            }
            "grant" | "revoke" if name(self, 1) => Some("grant"),
            "copy" if self.peek_at(1) == Some(&T::LParen) => Some("copy"),
            "use" | "show" | "describe" | "explain" | "pragma" | "attach" | "backup" | "load" | "copy" | "handler" if name(self, 1) => {
                Some("statement")
            }
            "if" | "while" if self.peek_at(1) == Some(&T::LParen) => Some("if"),
            "begin" | "commit" | "rollback" | "vacuum" => Some("statement"),
            "kill" if self.peek_at(1) == Some(&T::Num) => Some("statement"),
            _ => None,
        };
        let keyword = keyword?;
        self.ev.stacked = Some(keyword);
        if keyword == "waitfor" {
            self.ev.danger_calls += 1;
        }
        // The body is not validated beyond not containing foreign bytes.
        while let Some(t) = self.peek() {
            match t {
                T::Semi => break,
                T::Str { closed: false, quote } if self.quote != Some(*quote) || self.pos + 1 != self.toks.len() => return None,
                T::Word(w) => {
                    let w = w.as_str();
                    if DANGER_FUNCTIONS.contains(&w) || DANGER_PREFIXES.iter().any(|p| w.starts_with(p)) {
                        self.ev.danger_calls += 1;
                    }
                    self.pos += 1;
                }
                _ => self.pos += 1,
            }
        }
        Some(())
    }

    /// Parse the whole token stream as a fragment placed after a value.
    /// `left` is the operand already present (the string the value closed,
    /// or nothing when the stream itself starts with an operand). Returns
    /// whether every token was accounted for.
    pub fn fragment(&mut self, left_is_literal: bool) -> bool {
        self.fragment_inner(left_is_literal).is_some() && self.at_end()
    }

    fn fragment_inner(&mut self, left_is_literal: bool) -> R<()> {
        let mut left = if left_is_literal {
            // The quoted context: token 0 is the string the value closed.
            self.pos = 1;
            Val::lit(Kind::Text)
        } else {
            match self.classify_start() {
                Start::Literal | Start::Name => self.expr(0)?,
                Start::Continuation => Val::dynamic(Kind::Name),
                Start::Statement => {
                    // A complete statement: parse it for what it contains,
                    // without treating it as an injected continuation.
                    return self.statement_list();
                }
            }
        };
        loop {
            left = self.infix(left, 0)?;
            // Stray closing parentheses end the application's own grouping.
            if self.peek() == Some(&T::RParen) && self.ev.leading_closes < 8 {
                self.pos += 1;
                self.ev.leading_closes += 1;
                left = Val::dynamic(left.kind);
                continue;
            }
            break;
        }
        self.clauses()?;
        if self.eat(&T::Semi) {
            return self.statement_list();
        }
        Some(())
    }

    fn statement_list(&mut self) -> R<()> {
        loop {
            self.statement()?;
            if !self.eat(&T::Semi) {
                return Some(());
            }
        }
    }
}
