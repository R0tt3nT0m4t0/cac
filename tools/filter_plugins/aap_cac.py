# -*- coding: utf-8 -*-
"""Convert raw AAP API objects into infra.aap_configuration CaC variables.

Used by extract_from25.yml:

    aap_raw | aap_cac_export(platform_gateway=true)

returns ``{"files": {<file name>: <yaml text>}, "summary": {<var>: <count>}}``.

Design rules:
  * Objects reference each other by *name* (never by database id) so the
    output can be applied to a different cluster.
  * System/managed objects (built-in credential types, managed EEs, system
    job schedules, ...) are skipped: the target cluster already has them.
  * Secrets are never returned by the API (``$encrypted$``). They are replaced
    by Jinja references to ``cac_secrets`` and a ``secrets_template.yml`` is
    produced so they can be filled in and vault-encrypted.
  * Any user content containing Jinja markers (``{{``, ``{%``, ``{#``) is
    tagged ``!unsafe`` so Ansible does not try to template it at push time.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json

import yaml

ENCRYPTED = "$encrypted$"
JINJA_MARKERS = ("{{", "{%", "{#")

UJT_TYPES = {
    "job": "job_template",
    "job_template": "job_template",
    "workflow_job": "workflow_job_template",
    "workflow_job_template": "workflow_job_template",
    "project_update": "project",
    "project": "project",
    "inventory_update": "inventory_source",
    "inventory_source": "inventory_source",
    "workflow_approval": "workflow_approval",
    "workflow_approval_template": "workflow_approval",
    "system_job": "system_job_template",
    "system_job_template": "system_job_template",
}


# --------------------------------------------------------------------------
# YAML output helpers
# --------------------------------------------------------------------------
class Unsafe(str):
    """User content that must not be templated by Ansible."""


class SecretRef(str):
    """A Jinja reference that *must* be templated at push time."""


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _represent_str(dumper, data, tag="tag:yaml.org,2002:str"):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar(tag, str(data), style=style)


_Dumper.add_representer(str, _represent_str)
_Dumper.add_representer(SecretRef, _represent_str)
_Dumper.add_representer(Unsafe, lambda d, v: _represent_str(d, v, tag="!unsafe"))


class _NoDatesLoader(yaml.SafeLoader):
    """SafeLoader that keeps dates/times as plain strings."""


_NoDatesLoader.yaml_implicit_resolvers = {
    k: [r for r in v if r[0] != "tag:yaml.org,2002:timestamp"]
    for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _protect(value):
    """Recursively mark strings with Jinja markers as !unsafe."""
    if isinstance(value, SecretRef):
        return value
    if isinstance(value, str):
        if any(m in value for m in JINJA_MARKERS):
            return Unsafe(value)
        return str(value)
    if isinstance(value, dict):
        return {str(k): _protect(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_protect(v) for v in value]
    return value


def _dump(var_name, items, header):
    body = yaml.dump(
        {var_name: _protect(items)},
        Dumper=_Dumper,
        default_flow_style=False,
        sort_keys=False,
        allow_unicode=True,
        width=1000,
    )
    return "---\n# {0}\n{1}...\n".format(header, body)


# --------------------------------------------------------------------------
# Generic helpers
# --------------------------------------------------------------------------
def _sf(obj, field, attr="name"):
    """summary_fields.<field>.<attr> or None."""
    value = (obj.get("summary_fields") or {}).get(field)
    if isinstance(value, dict):
        return value.get(attr)
    return None


def _org(obj):
    return _sf(obj, "organization")


def _clean(data, keep=()):
    """Drop keys whose value is None or '' (unless listed in keep)."""
    return {k: v for k, v in data.items() if k in keep or v not in (None, "")}


def _copy(obj, fields):
    return {f: obj.get(f) for f in fields if f in obj}


def _ask_fields(obj):
    return {k: v for k, v in obj.items() if k.startswith("ask_") and k.endswith("_on_launch")}


def _vars(text):
    """Turn an API 'variables'/'extra_vars' string into a dict when possible."""
    if text in (None, "", "---", "{}"):
        return None
    if isinstance(text, dict):
        return text or None
    try:
        parsed = yaml.load(text, Loader=_NoDatesLoader)  # noqa: S506 - safe loader subclass
    except yaml.YAMLError:
        return text
    if isinstance(parsed, dict):
        return parsed or None
    return text


def _names(items):
    return [i.get("name") for i in items or [] if i.get("name")]


def _key(*parts):
    """Jinja-safe string literal used inside a secret reference."""
    return json.dumps("/".join(p for p in parts if p), ensure_ascii=False)


def _by_id(objs):
    return {str(o.get("id")): o for o in objs or []}


def _lookup(mapping, obj_id):
    return (mapping or {}).get(str(obj_id))


def _not_managed(objs):
    return [o for o in objs or [] if not o.get("managed")]


# --------------------------------------------------------------------------
# Converters
# --------------------------------------------------------------------------
class Exporter(object):
    def __init__(self, raw, platform_gateway=True, export_sourced_hosts=False):
        self.raw = raw or {}
        self.gateway = platform_gateway
        self.export_sourced_hosts = export_sourced_hosts
        self.secrets = {}
        self.warnings = []

    def r(self, key):
        return self.raw.get(key) or []

    # -- secrets ------------------------------------------------------------
    def _secret(self, section, owner_key, field, value):
        """Replace an encrypted value by a reference into cac_secrets."""
        if value != ENCRYPTED:
            return value
        self.secrets.setdefault(section, {}).setdefault(owner_key, {})[field] = "CHANGEME"
        return SecretRef(
            "{{{{ cac_secrets.{0}[{1}][{2}] }}}}".format(
                section, _key(owner_key), json.dumps(field)
            )
        )

    def _unique_keys(self, objs):
        """Secret key per object: name, or org/name when the name is reused."""
        seen = {}
        for o in objs:
            seen[o.get("name")] = seen.get(o.get("name"), 0) + 1
        return {
            o.get("id"): (o.get("name") if seen[o.get("name")] == 1
                          else "{0}/{1}".format(_org(o) or "-", o.get("name")))
            for o in objs
        }

    # -- identity -----------------------------------------------------------
    def organizations(self):
        out = {}
        orgs = self.r("organizations")
        galaxy = self.raw.get("galaxy_credentials") or {}
        ctrl_orgs = self.r("controller_organizations") if self.gateway else orgs

        if self.gateway:
            out["aap_organizations"] = [
                _clean({"name": o["name"], "description": o.get("description")})
                for o in _not_managed(orgs)
            ]
        ctrl = []
        for o in ctrl_orgs:
            item = {"name": o["name"]}
            if not self.gateway:
                item["description"] = o.get("description")
            item["max_hosts"] = o.get("max_hosts")
            item["default_environment"] = _sf(o, "default_environment")
            gc = _lookup(galaxy, o.get("id"))
            if gc:
                item["galaxy_credentials"] = _names(gc)
            item = _clean(item)
            if len(item) > 1 or not self.gateway:
                ctrl.append(item)
        out["controller_organizations"] = ctrl
        return out

    def teams(self):
        var = "aap_teams" if self.gateway else "controller_teams"
        return {var: [
            _clean({"name": t["name"], "description": t.get("description"),
                    "organization": _org(t)})
            for t in _not_managed(self.r("teams"))
        ]}

    def users(self):
        var = "aap_user_accounts" if self.gateway else "controller_user_accounts"
        users = []
        for u in _not_managed(self.r("users")):
            if u.get("username", "").startswith("_"):
                continue  # internal service accounts (e.g. _system)
            item = _copy(u, ("username", "first_name", "last_name", "email",
                             "is_superuser"))
            if not self.gateway:
                item["is_system_auditor"] = u.get("is_system_auditor", False)
            # Passwords cannot be exported; new users must reset theirs.
            users.append(_clean(item, keep=("is_superuser",)))
        return {var: users}

    # -- credentials --------------------------------------------------------
    def credential_types(self):
        return {"controller_credential_types": [
            _clean({"name": c["name"], "description": c.get("description"),
                    "kind": c.get("kind"), "inputs": c.get("inputs") or {},
                    "injectors": c.get("injectors") or {}},
                   keep=("inputs", "injectors"))
            for c in _not_managed(self.r("credential_types"))
        ]}

    def credentials(self):
        creds = _not_managed(self.r("credentials"))
        keys = self._unique_keys(creds)
        out = []
        for c in creds:
            item = {"name": c["name"], "description": c.get("description"),
                    "credential_type": _sf(c, "credential_type"),
                    "organization": _org(c)}
            if not item["organization"]:
                owners = (c.get("summary_fields") or {}).get("owners") or []
                for owner in owners:
                    if owner.get("type") in ("user", "team"):
                        item[owner["type"]] = owner.get("name")
                        break
            inputs = {k: self._secret("credentials", keys[c["id"]], k, v)
                      for k, v in (c.get("inputs") or {}).items()}
            if inputs:
                item["inputs"] = inputs
                if any(isinstance(v, SecretRef) for v in inputs.values()):
                    # Do not overwrite secrets on objects that already exist
                    # unless explicitly asked to (-e cac_update_secrets=true).
                    item["update_secrets"] = SecretRef(
                        "{{ cac_update_secrets | default(false) }}")
            out.append(_clean(item))
        return {"controller_credentials": out}

    def credential_input_sources(self):
        creds = _by_id(self.r("credentials"))
        out = []
        for s in self.r("credential_input_sources"):
            target = _lookup(creds, s.get("target_credential")) or {}
            out.append(_clean({
                "description": s.get("description"),
                "target_credential": target.get("name") or _sf(s, "target_credential"),
                "input_field_name": s.get("input_field_name"),
                "source_credential": _sf(s, "source_credential"),
                "metadata": s.get("metadata") or None,
            }))
        return {"controller_credential_input_sources": out}

    def execution_environments(self):
        return {"controller_execution_environments": [
            _clean({"name": e["name"], "description": e.get("description"),
                    "image": e.get("image"), "pull": e.get("pull"),
                    "organization": _org(e), "credential": _sf(e, "credential")})
            for e in _not_managed(self.r("execution_environments"))
        ]}

    def notification_templates(self):
        nts = self.r("notification_templates")
        keys = self._unique_keys(nts)
        out = []
        for n in nts:
            conf = {k: self._secret("notifications", keys[n["id"]], k, v)
                    for k, v in (n.get("notification_configuration") or {}).items()}
            out.append(_clean({
                "name": n["name"], "description": n.get("description"),
                "organization": _org(n),
                "notification_type": n.get("notification_type"),
                "notification_configuration": conf,
                "messages": n.get("messages"),
            }))
        return {"controller_notifications": out}

    def labels(self):
        return {"controller_labels": [
            {"name": lb["name"], "organization": _org(lb)} for lb in self.r("labels")
        ]}

    # -- projects & inventories ---------------------------------------------
    def projects(self):
        out = []
        for p in self.r("projects"):
            item = {"name": p["name"], "description": p.get("description"),
                    "organization": _org(p),
                    "scm_type": p.get("scm_type") or "",
                    "default_environment": _sf(p, "default_environment"),
                    "credential": _sf(p, "credential"),
                    "signature_validation_credential": _sf(p, "signature_validation_credential")}
            item.update(_copy(p, ("scm_url", "scm_branch", "scm_refspec", "scm_clean",
                                  "scm_delete_on_update", "scm_track_submodules",
                                  "scm_update_on_launch", "scm_update_cache_timeout",
                                  "allow_override", "timeout")))
            if not item["scm_type"]:
                item["local_path"] = p.get("local_path")
            out.append(_clean(item, keep=("scm_type",)))
        return {"controller_projects": out}

    def inventories(self):
        input_invs = self.raw.get("input_inventories") or {}
        out = []
        for i in self.r("inventories"):
            item = {"name": i["name"], "description": i.get("description"),
                    "organization": _org(i), "kind": i.get("kind"),
                    "host_filter": i.get("host_filter"),
                    "variables": _vars(i.get("variables")),
                    "prevent_instance_group_fallback": i.get("prevent_instance_group_fallback")}
            if i.get("kind") == "constructed":
                item["input_inventories"] = _names(_lookup(input_invs, i.get("id")))
            out.append(_clean(item))
        return {"controller_inventories": out}

    def inventory_sources(self):
        out = []
        for s in self.r("inventory_sources"):
            item = {"name": s["name"], "description": s.get("description"),
                    "inventory": _sf(s, "inventory"),
                    "organization": _sf(s, "organization") or _sf(s, "inventory", "organization_name"),
                    "credential": _sf(s, "credential"),
                    "execution_environment": _sf(s, "execution_environment"),
                    "source_project": _sf(s, "source_project"),
                    "source_vars": _vars(s.get("source_vars"))}
            item.update(_copy(s, ("source", "source_path", "scm_branch", "overwrite",
                                  "overwrite_vars", "update_on_launch",
                                  "update_cache_timeout", "enabled_var", "enabled_value",
                                  "host_filter", "limit", "verbosity", "timeout")))
            out.append(_clean(item))
        return {"controller_inventory_sources": out}

    def _static_inventories(self):
        """Inventories whose hosts/groups are defined by hand (exportable)."""
        result = {}
        for i in self.r("inventories"):
            if i.get("kind"):
                continue  # smart/constructed: content is computed
            if i.get("has_inventory_sources") and not self.export_sourced_hosts:
                continue  # content comes from an inventory source
            result[str(i["id"])] = i
        return result

    def hosts_and_groups(self):
        static = self._static_inventories()
        scripts = self.raw.get("inventory_scripts") or {}

        hosts = []
        for h in self.r("hosts"):
            if str(h.get("inventory")) not in static:
                continue
            hosts.append(_clean({
                "name": h["name"], "description": h.get("description"),
                "inventory": static[str(h["inventory"])]["name"],
                "enabled": h.get("enabled"),
                "variables": _vars(h.get("variables")),
            }))

        groups = []
        for g in self.r("groups"):
            inv = static.get(str(g.get("inventory")))
            if not inv:
                continue
            script = _lookup(scripts, inv["id"]) or {}
            members = script.get(g["name"]) or {}
            groups.append(_clean({
                "name": g["name"], "description": g.get("description"),
                "inventory": inv["name"],
                "variables": _vars(g.get("variables")),
                "hosts": sorted(members.get("hosts") or []) or None,
                "children": sorted(members.get("children") or []) or None,
            }))
        return {"controller_hosts": hosts, "controller_groups": groups}

    # -- templates ----------------------------------------------------------
    def _survey(self, kind, obj):
        spec = _lookup(self.raw.get("survey_specs") or {}, "{0}:{1}".format(kind, obj["id"]))
        if not spec or not spec.get("spec"):
            return None
        spec = json.loads(json.dumps(spec))
        for q in spec.get("spec", []):
            if q.get("default") == ENCRYPTED:
                q["default"] = ""  # password question defaults are never exported
        return spec

    def job_templates(self):
        out = []
        for j in self.r("job_templates"):
            item = {"name": j["name"], "description": j.get("description"),
                    "organization": _org(j),
                    "job_type": j.get("job_type"),
                    "inventory": _sf(j, "inventory"),
                    "project": _sf(j, "project"),
                    "playbook": j.get("playbook"),
                    "credentials": _names((j.get("summary_fields") or {}).get("credentials")) or None,
                    "execution_environment": _sf(j, "execution_environment"),
                    "labels": _names(((j.get("summary_fields") or {}).get("labels") or {}).get("results")) or None,
                    "extra_vars": _vars(j.get("extra_vars")),
                    "webhook_credential": _sf(j, "webhook_credential")}
            item.update(_copy(j, ("scm_branch", "forks", "limit", "verbosity", "job_tags",
                                  "skip_tags", "start_at_task", "timeout", "use_fact_cache",
                                  "host_config_key", "become_enabled", "diff_mode",
                                  "allow_simultaneous", "job_slice_count", "force_handlers",
                                  "webhook_service", "prevent_instance_group_fallback",
                                  "survey_enabled")))
            item.update(_ask_fields(j))
            item["survey_spec"] = self._survey("job_template", j)
            out.append(_clean(item))
        return {"controller_templates": out}

    def _ujt_ref(self, node, index):
        sf = (node.get("summary_fields") or {}).get("unified_job_template") or {}
        ujt_type = UJT_TYPES.get(sf.get("unified_job_type"), sf.get("unified_job_type"))
        ref = {"name": sf.get("name"), "type": ujt_type}
        target = _lookup(index.get(ujt_type), node.get("unified_job_template")) or {}
        if ujt_type == "inventory_source":
            ref["inventory"] = _clean({
                "name": _sf(target, "inventory"),
                "organization": {"name": _sf(target, "organization")
                                 or _sf(target, "inventory", "organization_name")},
            })
        elif ujt_type == "workflow_approval":
            ref["description"] = sf.get("description") or target.get("description") or ""
            ref["timeout"] = target.get("timeout", 0)
        elif _org(target):
            ref["organization"] = {"name": _org(target)}
        return ref

    def workflows(self):
        index = {
            "job_template": _by_id(self.r("job_templates")),
            "workflow_job_template": _by_id(self.r("workflow_job_templates")),
            "project": _by_id(self.r("projects")),
            "inventory_source": _by_id(self.r("inventory_sources")),
            "workflow_approval": _by_id(self.r("workflow_approval_templates")),
        }
        nodes_by_wf = {}
        for n in self.r("workflow_job_template_nodes"):
            nodes_by_wf.setdefault(str(n.get("workflow_job_template")), []).append(n)

        out = []
        for w in self.r("workflow_job_templates"):
            nodes = sorted(nodes_by_wf.get(str(w["id"]), []), key=lambda n: n.get("id"))
            ident = {str(n["id"]): n.get("identifier") or str(n["id"]) for n in nodes}
            wf_nodes = []
            for n in nodes:
                node = {"identifier": ident[str(n["id"])],
                        "all_parents_must_converge": n.get("all_parents_must_converge", False),
                        "unified_job_template": self._ujt_ref(n, index)}
                if _sf(n, "inventory"):
                    node["inventory"] = {"name": _sf(n, "inventory"),
                                         "organization": {"name": _sf(n, "inventory", "organization_name")}}
                    if not node["inventory"]["organization"]["name"]:
                        del node["inventory"]["organization"]
                node.update(_clean(_copy(n, ("extra_data", "scm_branch", "job_type", "job_tags",
                                             "skip_tags", "limit", "diff_mode", "verbosity",
                                             "forks", "job_slice_count", "timeout"))))
                if not node.get("extra_data"):
                    node.pop("extra_data", None)
                related = {}
                for rel in ("success_nodes", "failure_nodes", "always_nodes"):
                    targets = [{"identifier": ident[str(t)]} for t in n.get(rel) or []
                               if str(t) in ident]
                    if targets:
                        related[rel] = targets
                if related:
                    node["related"] = related
                wf_nodes.append(node)

            item = {"name": w["name"], "description": w.get("description"),
                    "organization": _org(w),
                    "inventory": _sf(w, "inventory"),
                    "labels": _names(((w.get("summary_fields") or {}).get("labels") or {}).get("results")) or None,
                    "extra_vars": _vars(w.get("extra_vars")),
                    "webhook_credential": _sf(w, "webhook_credential")}
            item.update(_copy(w, ("limit", "scm_branch", "job_tags", "skip_tags",
                                  "allow_simultaneous", "survey_enabled", "webhook_service")))
            item.update(_ask_fields(w))
            item["survey_spec"] = self._survey("workflow_job_template", w)
            item["workflow_nodes"] = wf_nodes or None
            out.append(_clean(item))
        return {"controller_workflows": out}

    def schedules(self):
        index = {
            "job_template": _by_id(self.r("job_templates")),
            "workflow_job_template": _by_id(self.r("workflow_job_templates")),
            "project": _by_id(self.r("projects")),
            "inventory_source": _by_id(self.r("inventory_sources")),
        }
        out = []
        for s in self.r("schedules"):
            sf = (s.get("summary_fields") or {}).get("unified_job_template") or {}
            ujt_type = UJT_TYPES.get(sf.get("unified_job_type"))
            if ujt_type in (None, "system_job_template"):
                continue  # built-in cleanup schedules exist on every cluster
            target = _lookup(index.get(ujt_type), s.get("unified_job_template")) or {}
            item = {"name": s["name"], "description": s.get("description"),
                    "unified_job_template": sf.get("name"),
                    "organization": _org(target) or _sf(target, "organization"),
                    "rrule": s.get("rrule"), "enabled": s.get("enabled"),
                    "inventory": _sf(s, "inventory"),
                    "execution_environment": _sf(s, "execution_environment"),
                    "extra_data": s.get("extra_data") or None}
            item.update(_copy(s, ("limit", "scm_branch", "job_type", "job_tags", "skip_tags",
                                  "diff_mode", "verbosity", "forks", "timeout",
                                  "job_slice_count")))
            out.append(_clean(item))
        return {"controller_schedules": out}

    # -- driver -------------------------------------------------------------
    def run(self):
        sections = [
            ("organizations", self.organizations),
            ("teams", self.teams),
            ("users", self.users),
            ("credential_types", self.credential_types),
            ("credentials", self.credentials),
            ("credential_input_sources", self.credential_input_sources),
            ("execution_environments", self.execution_environments),
            ("notification_templates", self.notification_templates),
            ("labels", self.labels),
            ("projects", self.projects),
            ("inventories", self.inventories),
            ("inventory_sources", self.inventory_sources),
            ("hosts_and_groups", self.hosts_and_groups),
            ("job_templates", self.job_templates),
            ("workflows", self.workflows),
            ("schedules", self.schedules),
        ]
        files, summary = {}, {}
        for _name, func in sections:
            for var, items in func().items():
                summary[var] = len(items)
                if items:
                    files["{0}.yml".format(var)] = _dump(
                        var, sorted(items, key=_sort_key), "{0} object(s)".format(len(items)))
        if self.secrets:
            files["secrets_template.yml"] = (
                "---\n"
                "# Secrets that cannot be read from the API.\n"
                "# Copy to secrets.yml, replace every CHANGEME and encrypt it:\n"
                "#   ansible-vault encrypt secrets.yml\n"
                + yaml.dump({"cac_secrets": self.secrets}, Dumper=_Dumper,
                            default_flow_style=False, sort_keys=True,
                            allow_unicode=True, width=1000)
                + "...\n"
            )
        return {"files": files, "summary": summary, "warnings": self.warnings}


def _sort_key(item):
    return (str(item.get("organization") or item.get("inventory") or ""),
            str(item.get("name") or item.get("username") or ""))


def aap_cac_export(raw, platform_gateway=True, export_sourced_hosts=False):
    return Exporter(raw, platform_gateway=bool(platform_gateway),
                    export_sourced_hosts=bool(export_sourced_hosts)).run()


def extract_results_if_paginated(body):
    """Return body['results'] for list endpoints, the body itself otherwise."""
    if isinstance(body, dict) and "results" in body and "count" in body:
        return body["results"]
    return body


def aap_detail_items(objs, url_template, key_prefix=""):
    """[{key, url}] for per-object requests; url_template contains '{id}'."""
    return [{"key": "{0}{1}".format(key_prefix, o["id"]),
             "url": url_template.replace("{id}", str(o["id"]))}
            for o in objs or []]


class FilterModule(object):
    def filters(self):
        return {
            "aap_cac_export": aap_cac_export,
            "extract_results_if_paginated": extract_results_if_paginated,
            "aap_detail_items": aap_detail_items,
        }
