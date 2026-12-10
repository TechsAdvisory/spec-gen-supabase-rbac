# spec-gen-supabase-rbac

> [!WARNING]
> **Prototype.** This project is at the prototype stage and has not been fully tested in production. The spec format and the generated SQL may still change. Review the generated policies before using them on real data.

Generate Supabase Row Level Security (RLS), and with it a full role-based access control (RBAC) framework, from a business spec.

## The problem

In a typical Supabase app, access rules live in three places that drift apart:

- **The business decision.** Someone (a founder, a client, a product owner) decides who may see and change which data. It is usually written in a document or a spreadsheet, and nobody keeps it up to date once development starts.
- **The database.** RLS policies are written by hand, one table at a time. They are hard to review, and nobody can tell by reading them whether they match what the business decided.
- **The app.** The UI checks role names to decide which buttons to show. The same rule is repeated in many places, and each copy can drift from the database.

The results are familiar: a role sees data it should not, a button leads to an error because the database refuses, a new role needs changes across the whole codebase, and nobody can say whether the system matches what the client signed off.

RLS on its own does not solve this. It enforces rules well, but it cannot be the source of truth: the business cannot read it, review it or approve it.

## The solution

Write access rules **once**, in business words, in the spec. Generate everything else from it.

- The spec is the **Data Permission Matrix**: which role may do what with which data. People read and change it there directly; there is no separate copy to keep in step.
- A generator turns the matrix into the database's access control: roles, permissions, RLS policies.
- The database enforces access, and tells the app what the signed-in person may do.
- The app asks only "may this person do this?". It never knows a role name.
- Generated tests prove each cell of the matrix, and a check stops changes when the database no longer matches the spec.

The spec is the source of truth. The database carries it out. The app follows the database.

## Architecture

```
┌────────────────────────────────────┐
│  Spec = Data Permission Matrix     │   people decide here, directly in the spec;
│  actors · matrix (cells: scopes)   │   a change is a reviewed pull request
└─────────────────┬──────────────────┘
                  │
                  ▼
┌────────────────────────────────────┐
│  Generator                         │
└──┬──────────┬──────────┬────────┬──┘
   │          │          │        │
   ▼          ▼          ▼        ▼
 Access     Access     Tests    Check
 model      rules               (spec ↔ database ↔ app)
 (roles,    (RLS per
 perms)     table)
                  │
                  ▼
┌────────────────────────────────────┐
│  Supabase database                 │   enforces access on every query
└─────────────────┬──────────────────┘
                  │  "what may I do?"
                  ▼
┌────────────────────────────────────┐
│  App                               │   shows only what the person may use
└────────────────────────────────────┘
```

### The parts

**Access model.** A small, fixed foundation in the database: which user has which role, and which permissions each role has. Users and the app cannot change it; only the generator and administrators can.

**Access rules.** One set of RLS rules per table that stores spec data. The rules check **permissions**, never role names. So changing a cell in the matrix changes only the permission data, not the rules. The rules change only when a table starts using a new kind of scope.

**App permissions.** When a person signs in, the app loads the list of what they may do, once. It uses it to decide what to show. Which records they may actually read or change is always decided by the database. This also lets the app tell "no data" from "no access".

**Tests** (planned). For every cell of the matrix, a generated test signs in as that role and tries a record inside the scope and one outside it. Access is proved, not assumed.

**Check** (planned). Run before every merge. It fails when the matrix is inconsistent, when the database differs from the matrix, when a table has rules the generator did not write, or when the app checks a role name instead of a permission.

## The Data Permission Matrix

Rows are data, columns are roles. Every cell says two things:

- **what** the role may do: read, or edit;
- **which records**: the **scope**.

```
                       Shipment                  Proof of delivery
Platform operator      Read: all                 Read: all
Dispatcher             Read + Edit: tenant       Read: tenant
Customer service       Read: tenant              Read: tenant
Driver                 Read: owner               Read + Edit: owner
```

### Levels

| Level | Allows |
|---|---|
| Read | viewing records in the scope |
| Edit | creating and changing records in the scope |
| None (or empty) | nothing |

### Scopes

A scope is either every record, or "the record's column equals one of my values". The spec declares every scope it uses; nothing is built into the framework. The example uses three:

| Scope | Records | Column | AWS IAM analogy |
|---|---|---|---|
| `all` | every record | | `Resource: "*"` |
| `tenant` | records of my tenant (my company) | `tenant_id` | resources in my account |
| `owner` | records that belong to me, inside my tenant | `owner_id` | the principal's own resources |

They assume a typical multi-tenant app: every protected table has a `tenant_id`, and data that belongs to a person has an `owner_id`. A shipment's owner is the driver responsible for it; a proof of delivery's owner is the driver who recorded it. Tenants are isolated by default. A scope inside the tenant, such as `owner`, also checks the tenant, so nobody can reach or write into another tenant's data. Only `all` crosses tenants.

Scopes are dynamic. A spec can declare others, such as `region` or `depot`, and the framework's database schema stays the same.

As in AWS, the policy holds only the pattern. The concrete values, such as which tenant a user belongs to, are stored on the user in the database as attributes, like tags on an AWS principal. They are never in the spec.

## Spec

The generator reads two JSON files from the spec: **actors** (the roles) and the **Data Permission Matrix**. A complete example is in [`examples/logistics/spec`](examples/logistics/spec).

### Actors

`actors.json` lists the roles. Each actor has an id, a version, a name, a description and an **identity**: the role name a user carries in the database.

```json
{
  "id": "actor-driver",
  "version": 1,
  "name": "Driver",
  "description": "Delivers the shipments assigned to them and records proof of delivery.",
  "identity": { "source": "table", "value": "driver" }
}
```

### Data Permission Matrix

`data-permission-matrix.json` lists the **roles** (columns), the **scopes**, and the **entries** (rows).

```json
"scopes": {
  "all":    "*",
  "tenant": { "column": "tenant_id", "user": "tenant", "type": "uuid" },
  "owner":  { "column": "owner_id",  "user": "id",     "type": "uuid", "within": ["tenant"] }
}
```

- `"*"` means every record.
- `column` is the record's column.
- `user` is what the column is compared with: `id` for the signed-in user, or the name of a user attribute such as `tenant`.
- `type` is the column's type.
- `within` names the wider scope this one sits inside. Its check is added, and "read: tenant, edit: owner" is allowed while the reverse is not.

Each row names its data, the table that stores it, and one cell per role:

```json
{
  "data": "Proof of delivery",
  "entity_id": "ent-proof-of-delivery",
  "table": "public.proofs_of_delivery",
  "access": {
    "actor-platform-operator": { "read": "all" },
    "actor-dispatcher":        { "read": "tenant" },
    "actor-customer-service":  { "read": "tenant" },
    "actor-driver":            { "read": "owner", "edit": "owner" }
  }
}
```

A role that is missing, or marked `"none"`, has no access.

## From spec to database

```
sql/init.sql                         written once, part of the framework
   the framework's own tables          users (role), user attributes, grants
   and helper functions                "may I?", "my values", "my grants"

spec/actors.json            ──┐
spec/data-permission-matrix.json ──┴─► node src/generate.ts <spec> <out>
                                             │  checks the spec first
                                             ├─► 01_access_policies.sql   RLS rules on each listed table
                                             └─► 02_access_grants.sql     one row per cell: role, action, scope
```

- **`sql/init.sql`** is plain SQL that ships with the framework. It creates only the framework's own access schema and knows no scope names. Apply it once.
- **The generator** never creates app tables. Your tables already exist; it only adds RLS rules to the tables named in the matrix.
- **Grants** change with every cell. **Policies** change only when a table starts using a scope it did not use before. Editing the matrix and regenerating is the whole workflow.
- Generated output for the example is in [`examples/logistics/generated`](examples/logistics/generated). Run `npm run example` to regenerate it.

## Principles

1. **The spec is the source of truth.** A change is made in the spec, goes through a reviewed pull request, and only then reaches the database.
2. **Deny by default.** Only a cell in the matrix grants access. Delete is denied in version 0.
3. **No default scope.** Every grant names a declared scope. An empty scope never quietly means "all".
4. **Edit never reaches wider than read.** Changing a record you cannot see makes no sense.
5. **Permissions, not roles.** The database rules and the app ask about permissions. Changing a cell touches only data, not rules.
6. **Roles are stored where users cannot change them.**
7. **Changes take effect at once.** When a dispatcher moves a shipment to another driver, the first driver loses access immediately.
8. **Generated output is never edited by hand.**
9. **The framework owns only its own schema.** App tables and their columns are yours.

## License

[Apache License 2.0](LICENSE).
