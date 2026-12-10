// spec-gen-supabase-rbac: generates Supabase RBAC (RLS policies and grants) from a spec.
//
// Usage: node src/generate.ts <spec-dir> <out-dir>
//
// Reads   <spec-dir>/actors.json and <spec-dir>/data-permission-matrix.json
// Writes  <out-dir>/01_access_policies.sql   per table: RLS policies
//         <out-dir>/02_access_grants.sql     per cell: what each role may do
//
// Needs sql/init.sql applied first: it holds the framework's own schema (access.*). App tables are never created here.

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

// ─── Spec ────────────────────────────────────────────────────────────────────

type Level = 'read' | 'edit'

/**
 * A scope: every record ("*"), or "the record's `column` equals one of the user's values".
 * `user` is "id" (the signed-in user's id) or the name of a user attribute (e.g. "tenant").
 * `type` is the column's type, so the user's values are cast and the column's index is used (default text).
 * `within` lists wider scopes this one sits inside: their tests are added to this scope's test,
 * and the "edit no wider than read" check uses them.
 */
type ScopeDef = '*' | { column: string; user: string; type?: string; within?: string[] }

type Actor = {
  id: string
  name: string
  identity: { source: 'table'; value: string }
}

/** A cell: a read scope and an optional edit scope. */
type Cell = { read: string; edit?: string }

type Entry = {
  data: string
  entity_id: string
  table: string
  access: Record<string, Cell | 'none'>
}

type Matrix = {
  id: 'data-permission-matrix'
  version: number
  roles: string[]
  /** Every scope the matrix uses, declared here: nothing is built in. */
  scopes: Record<string, ScopeDef>
  entries: Entry[]
}

type Spec = { actors: Actor[]; matrix: Matrix }

const USER_ID = 'id' // reserved: the signed-in user's id, auth.uid()

// ─── Model: what the database needs ──────────────────────────────────────────

type Grant = { role: string; action: string; scope: string }

type TablePolicy = {
  entity: string // 'shipment', used in action names
  table: string
  read: string[] // scopes any role reads this table with
  edit: string[] // scopes any role edits this table with
}

type Model = { scopes: Record<string, ScopeDef>; grants: Grant[]; tables: TablePolicy[] }

// ─── 1. Load ─────────────────────────────────────────────────────────────────

function loadSpec(dir: string): Spec {
  const read = (file: string) => JSON.parse(readFileSync(join(dir, file), 'utf8'))
  return { actors: read('actors.json'), matrix: read('data-permission-matrix.json') }
}

// ─── 2. Check ────────────────────────────────────────────────────────────────

function check(spec: Spec): string[] {
  const errors: string[] = []
  const actors = new Map(spec.actors.map((a) => [a.id, a]))
  const scopes = spec.matrix.scopes ?? {}
  if (!Object.keys(scopes).length) errors.push('data-permission-matrix: "scopes" must declare the scopes it uses')

  for (const role of spec.matrix.roles) {
    const actor = actors.get(role)
    if (!actor) errors.push(`${role}: not in actors.json`)
    else if (actor.identity?.source !== 'table') errors.push(`${role}: identity.source must be "table"`)
  }

  for (const [name, def] of Object.entries(scopes)) {
    if (def === '*') continue
    if (!def.column || !def.user) errors.push(`scope "${name}": needs "column" and "user", or "*"`)
    if (def.type && !/^[a-z][a-z0-9_]*$/.test(def.type)) errors.push(`scope "${name}": bad type "${def.type}"`)
    for (const w of def.within ?? []) if (!scopes[w]) errors.push(`scope "${name}": within unknown scope "${w}"`)
  }

  for (const e of spec.matrix.entries) {
    for (const [role, cell] of Object.entries(e.access)) {
      const where = `${e.data} (${e.entity_id}), ${role}`
      if (!spec.matrix.roles.includes(role)) errors.push(`${where}: role not listed in roles`)
      if (cell === 'none') continue
      if (typeof cell !== 'object' || !cell.read) {
        errors.push(`${where}: expected { "read": <scope>, "edit"?: <scope> } or "none"`)
        continue
      }
      for (const scope of [cell.read, cell.edit].filter(Boolean) as string[])
        if (!scopes[scope]) errors.push(`${where}: unknown scope "${scope}" (known: ${Object.keys(scopes).join(', ')})`)
      if (cell.edit && !fitsWithin(cell.edit, cell.read, scopes))
        errors.push(`${where}: edit (${cell.edit}) is wider than read (${cell.read})`)
    }
  }
  return errors
}

/** Edit scope must be the read scope, sit inside it (`within`), or read must be every record. */
function fitsWithin(edit: string, read: string, scopes: Record<string, ScopeDef>): boolean {
  const e = scopes[edit]
  if (edit === read || scopes[read] === '*') return true
  return typeof e === 'object' && (e.within ?? []).includes(read)
}

// ─── 3. Build the model ──────────────────────────────────────────────────────

const entityName = (entityId: string) => entityId.replace(/^ent-/, '')
const unique = (xs: string[]) => [...new Set(xs)]

function buildModel(spec: Spec): Model {
  const roleOf = new Map(spec.actors.map((a) => [a.id, a.identity.value]))
  const grants: Grant[] = []
  const tables: TablePolicy[] = []

  for (const e of spec.matrix.entries) {
    const entity = entityName(e.entity_id)
    const cells = Object.entries(e.access).filter((c): c is [string, Cell] => c[1] !== 'none')

    for (const [actorId, cell] of cells) {
      const role = roleOf.get(actorId)!
      grants.push({ role, action: `${entity}:read`, scope: cell.read })
      if (cell.edit) grants.push({ role, action: `${entity}:edit`, scope: cell.edit })
    }

    // A policy gets a line only for scopes used on this table: the generator cannot see which columns a table has.
    tables.push({
      entity,
      table: e.table,
      read: unique(cells.map(([, c]) => c.read)),
      edit: unique(cells.flatMap(([, c]) => (c.edit ? [c.edit] : []))),
    })
  }
  return { scopes: spec.matrix.scopes, grants, tables }
}

// ─── 4. Render SQL ───────────────────────────────────────────────────────────

const HEADER = '-- GENERATED by spec-gen-supabase-rbac from the Data Permission Matrix. Do not edit.\n'
const q = (s: string) => `'${s.replace(/'/g, "''")}'`

/** The condition under which the user may perform `entity:level` on a row, one `or` line per scope. */
function condition(entity: string, level: Level, scopeNames: string[], scopes: Model['scopes']): string {
  const has = (scope: string) => `(select access.has(${q(`${entity}:${level}`)}, ${q(scope)}))`

  return scopeNames
    .map((name) => (scopes[name] === '*' ? has(name) : `(${[has(name), ...matches(name, scopes)].join(' and ')})`))
    .join('\n    or ')
}

/**
 * The row tests for a scope, plus those of every scope it sits `within`.
 * So "owner" (within "tenant") also checks the tenant: a user can never reach, or write into, another tenant.
 */
function matches(name: string, scopes: Model['scopes'], seen = new Set<string>()): string[] {
  const def = scopes[name]
  if (def === '*' || seen.has(name)) return []
  seen.add(name)
  const test =
    def.user === USER_ID
      ? `${def.column} = (select auth.uid())`
      : `${def.column} = any ((select access.my(${q(def.user)}))::${def.type ?? 'text'}[])`
  return [test, ...(def.within ?? []).flatMap((w) => matches(w, scopes, seen))]
}

function renderPolicies(model: Model): string {
  const blocks = model.tables.map((t) => {
    const name = t.table.split('.').pop()
    const out = [`-- ${t.entity}`, `alter table ${t.table} enable row level security;`, '']
    const policy = (suffix: string, sql: string) =>
      out.push(`drop policy if exists ${name}_${suffix} on ${t.table};`, sql, '')

    if (t.read.length) {
      const read = condition(t.entity, 'read', t.read, model.scopes)
      policy('read', `create policy ${name}_read on ${t.table} for select to authenticated using (\n    ${read}\n);`)
    }
    if (t.edit.length) {
      const edit = condition(t.entity, 'edit', t.edit, model.scopes)
      policy('insert', `create policy ${name}_insert on ${t.table} for insert to authenticated with check (\n    ${edit}\n);`)
      policy(
        'update',
        `create policy ${name}_update on ${t.table} for update to authenticated using (\n    ${edit}\n) with check (\n    ${edit}\n);`,
      )
    }
    out.push('-- No delete policy: delete is denied.', '')
    return out.join('\n')
  })
  return `${HEADER}\n${blocks.join('\n')}`
}

function renderGrants(model: Model): string {
  const rows = model.grants.map((g) => `  (${q(g.role)}, ${q(g.action)}, ${q(g.scope)})`)
  return `${HEADER}
delete from access.grants;

insert into access.grants (role, action, scope) values
${rows.join(',\n')};
`
}

// ─── 5. Run ──────────────────────────────────────────────────────────────────

function main([specDir, outDir]: string[]) {
  if (!specDir || !outDir) {
    console.error('Usage: node src/generate.ts <spec-dir> <out-dir>')
    process.exit(2)
  }

  const spec = loadSpec(specDir)
  const errors = check(spec)
  if (errors.length) {
    console.error(`Spec check failed:\n${errors.map((e) => `  - ${e}`).join('\n')}`)
    process.exit(1)
  }

  const model = buildModel(spec)
  mkdirSync(outDir, { recursive: true })
  writeFileSync(join(outDir, '01_access_policies.sql'), renderPolicies(model))
  writeFileSync(join(outDir, '02_access_grants.sql'), renderGrants(model))
  console.log(`Generated ${model.tables.length} tables, ${model.grants.length} grants → ${outDir}`)
}

main(process.argv.slice(2))
