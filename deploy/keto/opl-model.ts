import { Namespace, Context } from "@ory/keto-namespace-types"

class User implements Namespace {}

class Group implements Namespace {
  related: {
    members: User[]
  }
}

class Tenant implements Namespace {
  related: {
    admins: (User | Group)[]
    developers: (User | Group)[]
    viewers: (User | Group)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.admins.includes(ctx.subject),

    write: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.developers.includes(ctx.subject),

    read: (ctx: Context): boolean =>
      this.permits.write(ctx) ||
      this.related.viewers.includes(ctx.subject),
  }
}

class Project implements Namespace {
  related: {
    parent: Tenant[]
    admins: (User | Group)[]
    developers: (User | Group)[]
    viewers: (User | Group)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.admins.includes(ctx.subject) ||
      this.related.parent.traverse((t) => t.permits.manage(ctx)),

    write: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.developers.includes(ctx.subject) ||
      this.related.parent.traverse((t) => t.permits.write(ctx)),

    read: (ctx: Context): boolean =>
      this.permits.write(ctx) ||
      this.related.viewers.includes(ctx.subject) ||
      this.related.parent.traverse((t) => t.permits.read(ctx)),
  }
}

class KubeNamespace implements Namespace {
  related: {
    parent_tenant: Tenant[]
    parent_project: Project[]
    admins: (User | Group)[]
    developers: (User | Group)[]
    viewers: (User | Group)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.admins.includes(ctx.subject) ||
      this.related.parent_tenant.traverse((t) => t.permits.manage(ctx)) ||
      this.related.parent_project.traverse((p) => p.permits.manage(ctx)),

    write: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.developers.includes(ctx.subject) ||
      this.related.parent_tenant.traverse((t) => t.permits.write(ctx)) ||
      this.related.parent_project.traverse((p) => p.permits.write(ctx)),

    read: (ctx: Context): boolean =>
      this.permits.write(ctx) ||
      this.related.viewers.includes(ctx.subject) ||
      this.related.parent_tenant.traverse((t) => t.permits.read(ctx)) ||
      this.related.parent_project.traverse((p) => p.permits.read(ctx)),
  }
}

class SharedService implements Namespace {
  related: {
    owners: (User | Group)[]
    consumers: (Tenant | Project | KubeNamespace)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.owners.includes(ctx.subject),

    read: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.consumers.traverse((c) => c.permits.read(ctx)),
  }
}
