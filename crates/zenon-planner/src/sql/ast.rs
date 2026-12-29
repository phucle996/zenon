use zenon_core::{AutoIdKind, BoxMode, ColType, RowLockClause};

#[derive(Debug, Clone, PartialEq)]
pub enum Statement {
    CreateTable(CreateTableStmt),
    AlterTable(AlterTableStmt),
    DropTable(DropTableStmt),
    CreateIndex(CreateIndexStmt),
    DropIndex(DropIndexStmt),
    CreateRollup(CreateRollupStmt),
    CreateSnapshot(CreateSnapshotStmt),
    Insert(InsertStmt),
    Update(UpdateStmt),
    Delete(DeleteStmt),
    Query(QueryStmt),
    WithDml {
        ctes: Vec<CteDef>,
        target: Box<CteBody>,
    },
    Explain {
        analyze: bool,
        perf: bool,
        stmt: Box<Statement>,
    },
    Begin {
        isolation: Option<IsolationLevel>,
    },
    Commit,
    Rollback,
    Savepoint(String),
    RollbackToSavepoint(String),
    ReleaseSavepoint(String),
    Set {
        key: String,
        value: String,
    },
    Show {
        key: String,
    },
    Copy(CopyStmt),
    CreateRole(CreateRoleStmt),
    DropRole(DropRoleStmt),
    CreateUser(CreateUserStmt),
    DropUser {
        username: String,
    },
    Grant(GrantRevokeStmt),
    Revoke(GrantRevokeStmt),
    ResetPassword {
        username: String,
        password: String,
    },
    ShowRoles,
    ShowUsers,
    CreateNamespace(CreateNamespaceStmt),
    AlterNamespace {
        name: String,
        action: AlterNamespaceAction,
    },
    DropNamespace {
        name: String,
        if_exists: bool,
    },
    ShowNamespaces,
    ShowTables,
    DescribeTable {
        name: String,
    },
    SnapshotNamespace {
        ns_name: String,
        snap_name: String,
    },
    ShowSnapshots {
        ns_name: Option<String>,
    },
    RollbackSnapshot {
        ns_name: String,
        snap_name: String,
    },
    CloneNamespace {
        src_ns: String,
        snap_name: String,
        dst_ns: String,
        owner: Option<String>,
    },
    DropSnapshot {
        ns_name: String,
        snap_name: String,
    },
    CreateBackupProfile {
        name: String,
        target_uri: String,
        aead_key_hex: Option<String>,
        s3_access: Option<String>,
        s3_secret: Option<String>,
        s3_region: Option<String>,
        pitr_enabled: bool,
        timeout_ms: Option<u64>,
    },
    DropBackupProfile {
        name: String,
    },
    CreateBox(CreateBoxStmt),
    DropBox {
        name: String,
        if_exists: bool,
    },
    ShowBoxes,
    CreateBoxRule(CreateBoxRuleStmt),
    DropBoxRule {
        name: String,
        if_exists: bool,
    },
    ShowBoxRules,
    BoxOp(BoxOpStmt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateBoxStmt {
    pub name: String,
    pub if_not_exists: bool,
    pub mode: BoxMode,
    pub ttl_ms: u64,
    pub max_bytes: u64,
    pub dedup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxRuleTriggerAst {
    TableWrite {
        table: String,
        on_insert: bool,
        on_update: bool,
        on_delete: bool,
    },
    BoxPush {
        box_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxRuleActionAst {
    PushIntoBox {
        box_name: String,
        key_col: Option<String>,
        payload_col: Option<String>,
    },
    ApplyIntoTable {
        table: String,
        on_conflict_nothing: bool,
        consume: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateBoxRuleStmt {
    pub name: String,
    pub trigger: BoxRuleTriggerAst,
    pub action: BoxRuleActionAst,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BoxOpStmt {
    Push {
        box_name: String,
        key: Expr,
        payload: Expr,
    },
    Claim {
        box_name: String,
        limit: usize,
        lease_ms: u64,
    },
    Ack {
        box_name: String,
        seqs: Vec<u64>,
    },
    Pop {
        box_name: String,
        limit: usize,
    },
    Peek {
        box_name: String,
        limit: usize,
        as_json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationLevel {
    ReadUncommitted,
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionSpec {
    Hash {
        cols: Vec<String>,
        buckets: Option<u16>,
    },
    Range,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ColumnDefAst {
    pub name: String,
    pub col_type: ColType,
    pub not_null: bool,
    pub primary_key: bool,
    pub unique: bool,
    pub auto_id: AutoIdKind,
    pub default_expr: Option<Expr>,
    pub check_expr: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateTableStmt {
    pub if_not_exists: bool,
    pub name: String,
    pub columns: Vec<ColumnDefAst>,
    pub primary_key: Vec<String>,
    pub checks: Vec<(Option<String>, Expr)>,
    pub partition: Option<PartitionSpec>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AlterTableAction {
    AddColumn(ColumnDefAst),
    DropColumn {
        name: String,
        if_exists: bool,
    },
    RenameColumn {
        old_name: String,
        new_name: String,
    },
    SetNotNull {
        col_name: String,
    },
    DropNotNull {
        col_name: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct AlterTableStmt {
    pub table: String,
    pub action: AlterTableAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropTableStmt {
    pub if_exists: bool,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexColumnAst {
    pub name: String,
    pub desc: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateIndexStmt {
    pub unique: bool,
    pub local: bool,
    pub if_not_exists: bool,
    pub name: String,
    pub table: String,
    pub columns: Vec<IndexColumnAst>,
    pub predicate: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropIndexStmt {
    pub if_exists: bool,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RollupAggAst {
    pub func: AggFuncAst,
    pub col: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateRollupStmt {
    pub if_not_exists: bool,
    pub name: String,
    pub table: String,
    pub group_cols: Vec<String>,
    pub aggs: Vec<RollupAggAst>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSnapshotStmt {
    pub name: String,
    pub table: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyDirection {
    FromStdin,
    ToStdout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyStmt {
    pub table: String,
    pub columns: Vec<String>,
    pub direction: CopyDirection,
    pub options: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateNamespaceStmt {
    pub name: String,
    pub owner: Option<String>,
    pub ns_id: Option<u32>,
    pub replicas: Option<u16>,
    pub shards: Option<u16>,
    pub max_ram_mb: Option<u64>,
    pub max_disk_mb: Option<u64>,
    pub max_conns: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlterNamespaceAction {
    Suspend,
    Resume,
    SetQuota {
        max_ram_mb: Option<u64>,
        max_disk_mb: Option<u64>,
        max_conns: Option<u32>,
    },
    SetReplicas(u16),
    GrantOwner(Vec<String>),
    RevokeOwner(Vec<String>),
    ResetOwnerPassword(String),
    TransferOwner(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRoleStmt {
    pub name: String,
    pub level: Option<u16>,
    pub perms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropRoleStmt {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateUserStmt {
    pub username: String,
    pub password: String,
    pub role_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRevokeStmt {
    pub perms: Vec<String>,
    pub table: Option<String>,
    pub role_name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum OnConflictAction {
    DoNothing,
    DoUpdate {
        assignments: Vec<(String, Expr)>,
        filter: Option<Expr>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct OnConflictClause {
    pub target_cols: Vec<String>,
    pub action: OnConflictAction,
}

#[derive(Debug, Clone, PartialEq)]
pub enum InsertSource {
    Values(Vec<Vec<Expr>>),
    Query(Box<QueryStmt>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct InsertStmt {
    pub table: String,
    pub columns: Vec<String>,
    pub source: InsertSource,
    pub on_conflict: Option<OnConflictClause>,
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UpdateStmt {
    pub table: String,
    pub assignments: Vec<(String, Expr)>,
    pub from: Option<TableRef>,
    pub filter: Option<Expr>,
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeleteStmt {
    pub table: String,
    pub filter: Option<Expr>,
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CteBody {
    Query(Box<QueryStmt>),
    Insert(InsertStmt),
    Update(UpdateStmt),
    Delete(DeleteStmt),
    BoxPop {
        box_name: String,
        limit: usize,
    },
    BoxClaim {
        box_name: String,
        limit: usize,
        lease_ms: u64,
    },
    BoxPushFromCte {
        box_name: String,
        from_cte: String,
        key_expr: Expr,
        payload_expr: Expr,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct CteDef {
    pub name: String,
    pub col_aliases: Vec<String>,
    pub body: CteBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinType {
    Inner,
    Left,
    Right,
    Semi,
    Anti,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TableRef {
    pub name: String,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JoinClause {
    pub join_type: JoinType,
    pub table: TableRef,
    pub on: Expr,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    Wildcard,
    QualifiedWildcard(String),
    Expr { expr: Expr, alias: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrderByItem {
    pub expr: Expr,
    pub desc: bool,
    pub nulls_first: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QueryStmt {
    pub ctes: Vec<CteDef>,
    pub distinct: bool,
    pub projection: Vec<SelectItem>,
    pub from: Option<TableRef>,
    pub joins: Vec<JoinClause>,
    pub filter: Option<Expr>,
    pub group_by: Vec<Expr>,
    pub having: Option<Expr>,
    pub order_by: Vec<OrderByItem>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub row_lock: Option<RowLockClause>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOpAst {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOpAst {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFuncAst {
    Count,
    Sum,
    Min,
    Max,
    Avg,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LiteralAst {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Decimal(String),
    String(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Literal(LiteralAst),
    Param(u16),
    Column {
        table: Option<String>,
        name: String,
    },
    Binary {
        op: BinOpAst,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Unary {
        op: UnaryOpAst,
        expr: Box<Expr>,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    InList {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    Between {
        expr: Box<Expr>,
        lo: Box<Expr>,
        hi: Box<Expr>,
        negated: bool,
    },
    Like {
        expr: Box<Expr>,
        pattern: Box<Expr>,
        negated: bool,
    },
    Case {
        operand: Option<Box<Expr>>,
        when_then: Vec<(Expr, Expr)>,
        else_expr: Option<Box<Expr>>,
    },
    Cast {
        expr: Box<Expr>,
        target: ColType,
    },
    Aggregate {
        func: AggFuncAst,
        arg: Option<Box<Expr>>,
        distinct: bool,
    },
    Function {
        name: String,
        args: Vec<Expr>,
    },
    Exists {
        query: Box<QueryStmt>,
        negated: bool,
    },
    ScalarSubquery(Box<QueryStmt>),
}
