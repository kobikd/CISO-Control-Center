# Web Libraries Pillar Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a per-domain inventory of third-party client-side JS/CSS libraries (name, version, source URL, supply-chain posture, repo/homepage link, per-page presence, first/last seen) with Retire.js-resolved CVE flags. Surface in the asset drawer and on a new top-level Web Libraries page.

**Architecture:** Three new tables (`web_libraries`, `web_library_vulnerabilities`, `web_library_page_appearances`) populated from a new matcher `app/scanning/web_libraries.py` wired into the existing `run_web_recon_async` per-page loop. Retire.js JSON DB synced daily via a Celery beat task into Redis (`ccc:retire_js`) with a vendored fallback snapshot. Repo/homepage metadata sourced from a curated `library_metadata.yaml`. New router for global queries; per-asset endpoint added to `assets.py` mirroring `/detections`.

**Tech Stack:** Python 3.12 / FastAPI / SQLAlchemy 2.0 (async) / Celery 5 / Redis / MySQL 8 / Alembic / httpx / beautifulsoup4 + lxml / packaging / React 18 / Vite / Vitest / Tailwind.

**Spec:** `docs/superpowers/specs/2026-05-20-web-libraries-design.md`

---

## File Map

### New backend files
- `backend/app/models/web_library.py` — `WebLibrary`, `WebLibraryVulnerability`, `WebLibraryPageAppearance`, `Severity` enum
- `backend/app/scanning/web_libraries.py` — matcher + vuln resolver + persistence
- `backend/app/scanning/retire_cache.py` — Redis loader for Retire.js DB with vendored fallback
- `backend/app/scanning/retire_js_fallback.json` — minimal vendored Retire.js snapshot for dev / fallback
- `backend/app/scanning/library_metadata.yaml` — curated `name → (display_name, repository, homepage)` map
- `backend/app/scanning/library_metadata.py` — YAML loader (cached)
- `backend/app/schemas/web_library.py` — pydantic shapes
- `backend/app/api/v1/web_libraries.py` — global list + single-row endpoints
- `backend/alembic/versions/<id>_web_libraries.py` — migration
- `backend/tests/test_retire_cache.py`
- `backend/tests/test_library_metadata_loader.py`
- `backend/tests/test_web_libraries_parser_sri.py`
- `backend/tests/test_web_libraries_matcher.py`
- `backend/tests/test_web_libraries_vuln_resolver.py`
- `backend/tests/test_web_libraries_persistence.py`
- `backend/tests/test_web_libraries_routes_per_asset.py`
- `backend/tests/test_web_libraries_routes_global.py`
- `backend/tests/integration/test_web_libraries_e2e.py`

### Modified backend files
- `backend/requirements.txt` — add `packaging`
- `backend/app/models/__init__.py` — re-export new models
- `backend/app/scanning/web_recon.py` — extend `parse_html_assets` to return SRI map; modify `_persist_page_result` to return `int`; call matcher + persistence inside `run_web_recon_async`
- `backend/app/api/v1/assets.py` — add `GET /assets/{id}/web-libraries`
- `backend/app/main.py` — include new router
- `backend/workers/enrichment.py` — add `refresh_retire_js_db` task
- `backend/workers/celery_app.py` — add beat entry for `refresh_retire_js_db`

### New frontend files
- `frontend/src/api/webLibraries.ts` — typed axios client
- `frontend/src/pages/WebLibraries.tsx` — new top-level page
- `frontend/src/pages/WebLibraries.test.tsx`
- `frontend/src/components/assets/WebLibrariesSection.tsx` — inline drawer section helper (kept in this file for V1, not exported as a standalone primitive)

### Modified frontend files
- `frontend/src/components/assets/AssetDetailDrawer.tsx` — fetch + render Third-Party Libraries section
- `frontend/src/components/assets/AssetDetailDrawer.test.tsx` — extend
- `frontend/src/api/assets.ts` — add `listWebLibraries` and types (reuse `Asset` type for global page)
- `frontend/src/App.tsx` — register `/web-libraries` route
- `frontend/src/components/Sidebar.tsx` — add Web Libraries nav item

---

## Phase 1 — Foundation (deps, models, migration)

### Task 1: Add `packaging` dep

**Files:**
- Modify: `backend/requirements.txt`

- [ ] **Step 1: Append to requirements**

Edit `backend/requirements.txt` — add at the end:

```
packaging>=24.0
```

- [ ] **Step 2: Install in the running container**

Run: `docker compose exec backend pip install packaging>=24.0`

Expected: `Successfully installed packaging-…` (often already a transitive dep, in which case `Requirement already satisfied`).

- [ ] **Step 3: Verify import works**

Run: `docker compose exec backend python -c "from packaging.version import parse; print(parse('1.7.0') < parse('3.5.0'))"`

Expected: `True`

- [ ] **Step 4: Commit**

```bash
git add backend/requirements.txt
git commit -m "deps: packaging for semver-style Retire.js range comparison"
```

---

### Task 2: Define `Severity` enum + `WebLibrary` model

**Files:**
- Create: `backend/app/models/web_library.py`
- Test: `backend/tests/test_web_library_models.py`

- [ ] **Step 1: Write the failing model smoke test**

Create `backend/tests/test_web_library_models.py`:

```python
import pytest
from datetime import datetime
from app.models.web_library import WebLibrary, Severity


@pytest.mark.asyncio
async def test_web_library_persists_and_round_trips(db):
    from app.models.asset import Asset, AssetType, AssetStatus
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)

    lib = WebLibrary(
        asset_id=asset.id,
        library_name="jquery",
        version="3.6.0",
        repository_url="https://github.com/jquery/jquery",
        homepage_url="https://jquery.com",
        is_self_hosted=False,
        has_sri=False,
        source_url="https://code.jquery.com/jquery-3.6.0.min.js",
        is_vulnerable=True,
        severity_max=Severity.medium,
        first_seen_at=datetime.utcnow(),
        last_seen_at=datetime.utcnow(),
    )
    db.add(lib)
    await db.commit()
    await db.refresh(lib)
    assert lib.id is not None
    assert lib.severity_max == Severity.medium
```

- [ ] **Step 2: Run test — expect ImportError**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_library_models.py -v`

Expected: `ImportError: cannot import name 'WebLibrary' from 'app.models.web_library'` (module doesn't exist).

- [ ] **Step 3: Create the model file**

Create `backend/app/models/web_library.py`:

```python
import enum
from datetime import datetime
from sqlalchemy import BigInteger, Integer, String, Enum, TIMESTAMP, Boolean, ForeignKey, Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator
from app.database import Base


class BigIntegerPK(TypeDecorator):
    impl = BigInteger
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "sqlite":
            return dialect.type_descriptor(Integer())
        return dialect.type_descriptor(BigInteger())


class Severity(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class WebLibrary(Base):
    __tablename__ = "web_libraries"
    __table_args__ = (
        UniqueConstraint("asset_id", "library_name", "version", name="uq_web_lib_asset_name_version"),
        Index("ix_web_lib_asset", "asset_id"),
        Index("ix_web_lib_vulnerable", "is_vulnerable"),
        Index("ix_web_lib_name", "library_name"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    library_name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    repository_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    homepage_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_self_hosted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_sri: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source_url: Mapped[str] = mapped_column(String(1000), nullable=False)
    is_vulnerable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    severity_max: Mapped[Severity | None] = mapped_column(Enum(Severity), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)

    vulnerabilities: Mapped[list["WebLibraryVulnerability"]] = relationship(
        back_populates="web_library", cascade="all, delete-orphan", lazy="selectin",
    )
    page_appearances: Mapped[list["WebLibraryPageAppearance"]] = relationship(
        back_populates="web_library", cascade="all, delete-orphan", lazy="selectin",
    )


class WebLibraryVulnerability(Base):
    __tablename__ = "web_library_vulnerabilities"
    __table_args__ = (
        Index("ix_web_lib_vuln_parent", "web_library_id"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    web_library_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("web_libraries.id", ondelete="CASCADE"), nullable=False
    )
    identifier: Mapped[str] = mapped_column(String(50), nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    info_url: Mapped[str | None] = mapped_column(String(500), nullable=True)

    web_library: Mapped["WebLibrary"] = relationship(back_populates="vulnerabilities")


class WebLibraryPageAppearance(Base):
    __tablename__ = "web_library_page_appearances"
    __table_args__ = (
        UniqueConstraint("web_library_id", "scan_page_result_id", name="uq_web_lib_page"),
    )

    id: Mapped[int] = mapped_column(BigIntegerPK, primary_key=True, autoincrement=True)
    web_library_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("web_libraries.id", ondelete="CASCADE"), nullable=False
    )
    scan_page_result_id: Mapped[int] = mapped_column(
        BigIntegerPK, ForeignKey("scan_page_results.id", ondelete="CASCADE"), nullable=False
    )
    first_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(TIMESTAMP, nullable=False)

    web_library: Mapped["WebLibrary"] = relationship(back_populates="page_appearances")
```

- [ ] **Step 4: Run test — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_library_models.py -v`

Expected: 1 passed.

- [ ] **Step 5: Commit**

```bash
git add backend/app/models/web_library.py backend/tests/test_web_library_models.py
git commit -m "models: WebLibrary + WebLibraryVulnerability + WebLibraryPageAppearance"
```

---

### Task 3: Re-export new models from `__init__.py`

**Files:**
- Modify: `backend/app/models/__init__.py`

- [ ] **Step 1: Add the import and exports**

Read current `backend/app/models/__init__.py`, then edit. Add after the `from app.models.detection ...` line:

```python
from app.models.web_library import (
    WebLibrary, WebLibraryVulnerability, WebLibraryPageAppearance, Severity,
)
```

Append to `__all__`:

```python
    "WebLibrary", "WebLibraryVulnerability", "WebLibraryPageAppearance", "Severity",
```

- [ ] **Step 2: Verify imports work**

Run: `cd backend && PYTHONPATH=. .venv/bin/python -c "from app.models import WebLibrary, Severity; print(Severity.medium)"`

Expected: `Severity.medium`

- [ ] **Step 3: Commit**

```bash
git add backend/app/models/__init__.py
git commit -m "models: re-export web library models so alembic autogenerate sees them"
```

---

### Task 4: Alembic migration for the three new tables

**Files:**
- Create: `backend/alembic/versions/<auto-id>_web_libraries.py`

- [ ] **Step 1: Generate the revision**

Run from `backend/`:

```bash
.venv/bin/alembic revision --autogenerate -m "web libraries pillar"
```

Expected: a new file appears at `backend/alembic/versions/<id>_web_libraries.py`.

- [ ] **Step 2: Inspect the generated migration**

Open the new file and confirm it contains `op.create_table("web_libraries", ...)`, `op.create_table("web_library_vulnerabilities", ...)`, `op.create_table("web_library_page_appearances", ...)` with the indexes and unique constraints listed below.

Required artifacts in `upgrade()`:
- Three `op.create_table` calls (in the order: `web_libraries`, then the two children).
- Indexes: `ix_web_lib_asset`, `ix_web_lib_vulnerable`, `ix_web_lib_name`, `ix_web_lib_vuln_parent`.
- Unique constraints: `uq_web_lib_asset_name_version`, `uq_web_lib_page`.
- FKs with `ondelete='CASCADE'` from `web_libraries.asset_id` → `assets.id`, both child tables' parent FKs → `web_libraries.id`, and `web_library_page_appearances.scan_page_result_id` → `scan_page_results.id`.

If the autogenerate output is missing any of those, hand-edit the migration to add them.

`downgrade()` should drop in reverse order (children first, then parent).

- [ ] **Step 3: Apply the migration**

Run from `backend/`:

```bash
.venv/bin/alembic upgrade head
```

Expected output ends with `Running upgrade <previous> -> <new>, web libraries pillar`.

- [ ] **Step 4: Sanity check the schema**

Run: `docker compose exec mysql mysql -uccc -pccc ccc -e "DESCRIBE web_libraries; DESCRIBE web_library_vulnerabilities; DESCRIBE web_library_page_appearances;"`

Expected: three table descriptions matching the columns in `web_library.py`.

- [ ] **Step 5: Commit**

```bash
git add backend/alembic/versions/
git commit -m "migration: web_libraries + web_library_vulnerabilities + web_library_page_appearances"
```

---

### Task 5: Curated library metadata YAML + loader

**Files:**
- Create: `backend/app/scanning/library_metadata.yaml`
- Create: `backend/app/scanning/library_metadata.py`
- Test: `backend/tests/test_library_metadata_loader.py`

- [ ] **Step 1: Write the failing loader test**

Create `backend/tests/test_library_metadata_loader.py`:

```python
from app.scanning.library_metadata import load_metadata, lookup


def test_load_metadata_returns_dict_keyed_by_name():
    md = load_metadata()
    assert "jquery" in md
    name, repo, homepage = md["jquery"]
    assert name == "jQuery"
    assert "github.com" in repo
    assert "jquery.com" in homepage


def test_lookup_unknown_returns_fallback_display_name_and_nulls():
    name, repo, homepage = lookup("unknown-lib-xyz")
    assert name == "unknown-lib-xyz"
    assert repo is None
    assert homepage is None


def test_lookup_known_returns_metadata():
    name, repo, homepage = lookup("react")
    assert name == "React"
    assert "github.com/facebook/react" in repo
```

- [ ] **Step 2: Run test — expect ImportError**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_library_metadata_loader.py -v`

Expected: ImportError on `app.scanning.library_metadata`.

- [ ] **Step 3: Create the YAML catalog**

Create `backend/app/scanning/library_metadata.yaml`:

```yaml
# Curated repo + homepage links for libraries Retire.js identifies.
# Keyed by Retire.js library name (lowercase). Extend as new libs are seen.

- name: jquery
  display_name: jQuery
  repository: https://github.com/jquery/jquery
  homepage: https://jquery.com

- name: jquery-ui
  display_name: jQuery UI
  repository: https://github.com/jquery/jquery-ui
  homepage: https://jqueryui.com

- name: react
  display_name: React
  repository: https://github.com/facebook/react
  homepage: https://react.dev

- name: react-dom
  display_name: React DOM
  repository: https://github.com/facebook/react
  homepage: https://react.dev

- name: angular
  display_name: AngularJS
  repository: https://github.com/angular/angular.js
  homepage: https://angularjs.org

- name: angularjs
  display_name: AngularJS
  repository: https://github.com/angular/angular.js
  homepage: https://angularjs.org

- name: vue
  display_name: Vue.js
  repository: https://github.com/vuejs/vue
  homepage: https://vuejs.org

- name: bootstrap
  display_name: Bootstrap
  repository: https://github.com/twbs/bootstrap
  homepage: https://getbootstrap.com

- name: lodash
  display_name: Lodash
  repository: https://github.com/lodash/lodash
  homepage: https://lodash.com

- name: underscore.js
  display_name: Underscore.js
  repository: https://github.com/jashkenas/underscore
  homepage: https://underscorejs.org

- name: moment.js
  display_name: Moment.js
  repository: https://github.com/moment/moment
  homepage: https://momentjs.com

- name: backbone.js
  display_name: Backbone.js
  repository: https://github.com/jashkenas/backbone
  homepage: https://backbonejs.org

- name: ember
  display_name: Ember.js
  repository: https://github.com/emberjs/ember.js
  homepage: https://emberjs.com

- name: d3
  display_name: D3.js
  repository: https://github.com/d3/d3
  homepage: https://d3js.org

- name: handlebars.js
  display_name: Handlebars.js
  repository: https://github.com/handlebars-lang/handlebars.js
  homepage: https://handlebarsjs.com

- name: mustache.js
  display_name: Mustache.js
  repository: https://github.com/janl/mustache.js
  homepage: https://mustache.github.io

- name: knockout
  display_name: Knockout.js
  repository: https://github.com/knockout/knockout
  homepage: https://knockoutjs.com

- name: prototypejs
  display_name: Prototype.js
  repository: https://github.com/prototypejs/prototype
  homepage: http://prototypejs.org

- name: mootools
  display_name: MooTools
  repository: https://github.com/mootools/mootools-core
  homepage: https://mootools.net

- name: dojo
  display_name: Dojo Toolkit
  repository: https://github.com/dojo/dojo
  homepage: https://dojotoolkit.org

- name: yui
  display_name: YUI
  repository: https://github.com/yui/yui3
  homepage: https://yuilibrary.com

- name: extjs
  display_name: Ext JS
  repository: null
  homepage: https://www.sencha.com/products/extjs/

- name: tinymce
  display_name: TinyMCE
  repository: https://github.com/tinymce/tinymce
  homepage: https://www.tiny.cloud

- name: ckeditor
  display_name: CKEditor
  repository: https://github.com/ckeditor/ckeditor4
  homepage: https://ckeditor.com

- name: dompurify
  display_name: DOMPurify
  repository: https://github.com/cure53/DOMPurify
  homepage: https://github.com/cure53/DOMPurify

- name: marked
  display_name: Marked
  repository: https://github.com/markedjs/marked
  homepage: https://marked.js.org

- name: highlight.js
  display_name: highlight.js
  repository: https://github.com/highlightjs/highlight.js
  homepage: https://highlightjs.org

- name: prismjs
  display_name: Prism.js
  repository: https://github.com/PrismJS/prism
  homepage: https://prismjs.com

- name: select2
  display_name: Select2
  repository: https://github.com/select2/select2
  homepage: https://select2.org

- name: chart.js
  display_name: Chart.js
  repository: https://github.com/chartjs/Chart.js
  homepage: https://www.chartjs.org

- name: swiper
  display_name: Swiper
  repository: https://github.com/nolimits4web/swiper
  homepage: https://swiperjs.com

- name: axios
  display_name: Axios
  repository: https://github.com/axios/axios
  homepage: https://axios-http.com

- name: ag-grid
  display_name: AG Grid
  repository: https://github.com/ag-grid/ag-grid
  homepage: https://www.ag-grid.com

- name: socket.io
  display_name: Socket.IO
  repository: https://github.com/socketio/socket.io-client
  homepage: https://socket.io
```

- [ ] **Step 4: Create the loader**

Create `backend/app/scanning/library_metadata.py`:

```python
from __future__ import annotations
import os
from functools import lru_cache

import yaml

_YAML_PATH = os.path.join(os.path.dirname(__file__), "library_metadata.yaml")

# (display_name, repository_url|None, homepage_url|None)
Entry = tuple[str, str | None, str | None]


@lru_cache(maxsize=1)
def load_metadata() -> dict[str, Entry]:
    with open(_YAML_PATH) as f:
        raw = yaml.safe_load(f) or []
    out: dict[str, Entry] = {}
    for item in raw:
        name = (item.get("name") or "").lower()
        if not name:
            continue
        out[name] = (
            item.get("display_name") or name,
            item.get("repository") or None,
            item.get("homepage") or None,
        )
    return out


def lookup(library_name: str) -> Entry:
    md = load_metadata()
    entry = md.get(library_name.lower())
    if entry is not None:
        return entry
    return (library_name, None, None)
```

- [ ] **Step 5: Run test — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_library_metadata_loader.py -v`

Expected: 3 passed.

- [ ] **Step 6: Commit**

```bash
git add backend/app/scanning/library_metadata.yaml backend/app/scanning/library_metadata.py backend/tests/test_library_metadata_loader.py
git commit -m "metadata: curated library_metadata.yaml + cached loader"
```

---

## Phase 2 — Retire.js cache

### Task 6: Vendored Retire.js fallback snapshot

**Files:**
- Create: `backend/app/scanning/retire_js_fallback.json`

- [ ] **Step 1: Write a minimal viable snapshot**

Create `backend/app/scanning/retire_js_fallback.json`:

```json
{
  "jquery": {
    "extractors": {
      "uri": [
        "/jquery[/-]([0-9][0-9.a-z_\\-]+)/jquery(\\.min)?\\.js",
        "/([0-9][0-9.a-z_\\-]+)/jquery(\\.min)?\\.js",
        "jquery-([0-9][0-9.a-z_\\-]+)(\\.min)?\\.js"
      ],
      "filename": [
        "jquery-([0-9][0-9.a-z_\\-]+)(\\.min)?\\.js"
      ]
    },
    "vulnerabilities": [
      {
        "below": "1.9.0",
        "severity": "medium",
        "identifiers": {
          "summary": "Selector interpreted as HTML in jQuery <1.9.0",
          "CVE": ["CVE-2012-6708"]
        },
        "info": ["https://bugs.jquery.com/ticket/11290"]
      },
      {
        "atOrAbove": "1.0.3",
        "below": "3.5.0",
        "severity": "medium",
        "identifiers": {
          "summary": "Cross-site scripting via jQuery.htmlPrefilter",
          "CVE": ["CVE-2020-11022", "CVE-2020-11023"]
        },
        "info": ["https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/"]
      }
    ]
  },
  "bootstrap": {
    "extractors": {
      "uri": [
        "/bootstrap[/-]([0-9][0-9.a-z_\\-]+)/(?:js/)?bootstrap(\\.min)?\\.(?:js|css)",
        "/([0-9][0-9.a-z_\\-]+)/bootstrap(\\.min)?\\.(?:js|css)"
      ],
      "filename": [
        "bootstrap-([0-9][0-9.a-z_\\-]+)(\\.min)?\\.(?:js|css)"
      ]
    },
    "vulnerabilities": [
      {
        "atOrAbove": "3.0.0",
        "below": "3.4.0",
        "severity": "medium",
        "identifiers": {
          "summary": "XSS in data-target via Bootstrap <3.4.0",
          "CVE": ["CVE-2018-14040"]
        },
        "info": ["https://github.com/twbs/bootstrap/issues/26627"]
      }
    ]
  }
}
```

- [ ] **Step 2: Commit**

```bash
git add backend/app/scanning/retire_js_fallback.json
git commit -m "scanning: vendored Retire.js fallback snapshot for jquery + bootstrap"
```

---

### Task 7: Retire.js Redis cache loader

**Files:**
- Create: `backend/app/scanning/retire_cache.py`
- Test: `backend/tests/test_retire_cache.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_retire_cache.py`:

```python
import json
import pytest
import fakeredis.aioredis

from app.scanning.retire_cache import get_retire_db


@pytest.fixture
def fake_redis():
    return fakeredis.aioredis.FakeRedis(decode_responses=True)


@pytest.mark.asyncio
async def test_get_retire_db_uses_redis_when_present(fake_redis):
    payload = {"foo": {"extractors": {"uri": ["/foo-([0-9.]+).js"]}, "vulnerabilities": []}}
    await fake_redis.set("ccc:retire_js", json.dumps(payload))
    db = await get_retire_db(fake_redis)
    assert "foo" in db
    assert db["foo"]["extractors"]["uri"] == ["/foo-([0-9.]+).js"]


@pytest.mark.asyncio
async def test_get_retire_db_falls_back_to_vendored_snapshot(fake_redis):
    db = await get_retire_db(fake_redis)
    assert "jquery" in db
    assert "extractors" in db["jquery"]


@pytest.mark.asyncio
async def test_get_retire_db_falls_back_on_malformed_redis(fake_redis):
    await fake_redis.set("ccc:retire_js", "not-json")
    db = await get_retire_db(fake_redis)
    assert "jquery" in db  # fell back to vendored
```

- [ ] **Step 2: Install fakeredis if missing**

Run: `docker compose exec backend pip install fakeredis>=2.20.0`

If `fakeredis` is not in `requirements.txt`, add it (dev-only is fine but the existing tests already use it elsewhere — verify with `grep fakeredis backend/requirements.txt`; if absent, append `fakeredis>=2.20.0`).

- [ ] **Step 3: Run test — expect ImportError**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_retire_cache.py -v`

Expected: ImportError on `app.scanning.retire_cache`.

- [ ] **Step 4: Create the loader**

Create `backend/app/scanning/retire_cache.py`:

```python
from __future__ import annotations
import json
import logging
import os
import redis.asyncio as aioredis

log = logging.getLogger(__name__)

_REDIS_KEY = "ccc:retire_js"
_FALLBACK_PATH = os.path.join(os.path.dirname(__file__), "retire_js_fallback.json")


def _load_fallback() -> dict:
    with open(_FALLBACK_PATH) as f:
        return json.load(f)


async def get_retire_db(client: aioredis.Redis) -> dict:
    """Return the Retire.js DB from Redis, falling back to the vendored snapshot."""
    try:
        raw = await client.get(_REDIS_KEY)
        if raw:
            return json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        log.warning("retire_cache_malformed_redis err=%s", exc)
    except Exception as exc:
        log.warning("retire_cache_redis_err err=%s", exc)
    return _load_fallback()


async def store_retire_db(client: aioredis.Redis, data: dict, ttl_seconds: int = 48 * 3600) -> None:
    await client.set(_REDIS_KEY, json.dumps(data), ex=ttl_seconds)
```

- [ ] **Step 5: Run test — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_retire_cache.py -v`

Expected: 3 passed.

- [ ] **Step 6: Commit**

```bash
git add backend/app/scanning/retire_cache.py backend/tests/test_retire_cache.py
git commit -m "scanning: retire_cache (Redis-backed with vendored fallback)"
```

---

### Task 8: `refresh_retire_js_db` Celery task + beat entry

**Files:**
- Modify: `backend/workers/enrichment.py`
- Modify: `backend/workers/celery_app.py`

- [ ] **Step 1: Add the task to `enrichment.py`**

Edit `backend/workers/enrichment.py`. Add after the existing imports:

```python
from app.scanning import retire_cache as retire_cache_mod
```

Add the URL constant near the other URL constants:

```python
RETIRE_JS_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-master.json"
```

Add this async helper after `refresh_eol_data_async`:

```python
async def refresh_retire_js_db_async(client: aioredis.Redis) -> None:
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.get(RETIRE_JS_URL)
        resp.raise_for_status()
        data = resp.json()
    await retire_cache_mod.store_retire_db(client, data)
```

Add the Celery task at the end of the file (mirror `refresh_kev_feed`):

```python
@celery_app.task(name="workers.enrichment.refresh_retire_js_db")
def refresh_retire_js_db():
    client = _redis_client()
    try:
        asyncio.run(refresh_retire_js_db_async(client))
    finally:
        asyncio.run(client.aclose())
```

- [ ] **Step 2: Add the beat schedule entry**

Edit `backend/workers/celery_app.py`. After the `refresh-eol-every-24h` block, add a new entry inside the same `beat_schedule.update({...})` (or create a new `.update({...})` block to match style):

```python
celery_app.conf.beat_schedule.update({
    "refresh-retire-js-daily": {
        "task": "workers.enrichment.refresh_retire_js_db",
        "schedule": crontab(minute=0, hour=4),  # 04:00 UTC daily
    },
})
```

- [ ] **Step 3: Verify the task is registered**

Run: `docker compose exec backend python -c "from workers.celery_app import celery_app; print('workers.enrichment.refresh_retire_js_db' in celery_app.tasks)"`

Expected: `True`

- [ ] **Step 4: Smoke-fire the task (network required)**

Run: `docker compose exec backend python -c "from workers.enrichment import refresh_retire_js_db; refresh_retire_js_db.apply()"`

Expected: no exception. Then verify the key is set:

Run: `docker compose exec redis redis-cli STRLEN ccc:retire_js`

Expected: a number > 100000 (the JSON is ~MB-sized).

If the smoke fire fails due to no internet from the container, the fallback still works for the rest of the plan; note the failure in the commit message and continue.

- [ ] **Step 5: Commit**

```bash
git add backend/workers/enrichment.py backend/workers/celery_app.py
git commit -m "celery: refresh_retire_js_db task + daily 04:00 UTC beat"
```

---

## Phase 3 — Parser SRI map, matcher, vuln resolver

### Task 9: Extend `parse_html_assets` to return SRI map

**Files:**
- Modify: `backend/app/scanning/web_recon.py`
- Test: `backend/tests/test_web_libraries_parser_sri.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_web_libraries_parser_sri.py`:

```python
from app.scanning.web_recon import parse_html_assets


def test_script_with_integrity_returns_sri_true():
    html = '<html><body><script src="https://cdn.example.com/a.js" integrity="sha384-abc"></script></body></html>'
    scripts, links, sri = parse_html_assets(html)
    assert "https://cdn.example.com/a.js" in scripts
    assert sri.get("https://cdn.example.com/a.js") is True


def test_script_without_integrity_returns_sri_false():
    html = '<html><body><script src="https://cdn.example.com/b.js"></script></body></html>'
    scripts, links, sri = parse_html_assets(html)
    assert sri.get("https://cdn.example.com/b.js") is False


def test_link_with_integrity_returns_sri_true():
    html = '<html><head><link rel="stylesheet" href="https://cdn.example.com/x.css" integrity="sha384-xyz"></head></html>'
    scripts, links, sri = parse_html_assets(html)
    assert "https://cdn.example.com/x.css" in links
    assert sri.get("https://cdn.example.com/x.css") is True


def test_empty_integrity_attr_is_false():
    html = '<script src="https://cdn.example.com/c.js" integrity=""></script>'
    scripts, links, sri = parse_html_assets(html)
    assert sri.get("https://cdn.example.com/c.js") is False
```

- [ ] **Step 2: Run test — expect failures (signature mismatch)**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_parser_sri.py -v`

Expected: TypeError or ValueError on tuple unpacking — the current function returns 2 values, not 3.

- [ ] **Step 3: Update `parse_html_assets` signature + implementation**

Edit `backend/app/scanning/web_recon.py:87-91`. Replace the function with:

```python
def parse_html_assets(body: str) -> tuple[list[str], list[str], dict[str, bool]]:
    soup = BeautifulSoup(body, "lxml", parse_only=_STRAINER)
    scripts: list[str] = []
    links: list[str] = []
    sri: dict[str, bool] = {}
    for s in soup.find_all("script"):
        src = s.get("src")
        if not src:
            continue
        scripts.append(src)
        sri[src] = bool((s.get("integrity") or "").strip())
    for ln in soup.find_all("link"):
        href = ln.get("href")
        if not href:
            continue
        links.append(href)
        sri[href] = bool((ln.get("integrity") or "").strip())
    return scripts, links, sri
```

- [ ] **Step 4: Update callers in the same file**

In `build_observation_from_response` (around `web_recon.py:320-334`), replace the tuple unpacking:

```python
def build_observation_from_response(
    resp: httpx.Response,
    tls_issuer: str | None,
) -> RawObservation:
    headers: list[tuple[str, str]] = list(resp.headers.multi_items())
    body = resp.text or ""
    scripts, links, _sri = parse_html_assets(body) if body else ([], [], {})
    cookies = _cookie_names_from_headers(resp.headers)
    return RawObservation(
        headers=headers,
        tls_issuer=tls_issuer,
        script_srcs=scripts,
        link_hrefs=links,
        cookie_names=cookies,
    )
```

(The third return value is named `_sri` here because the existing observation type doesn't carry SRI — the matcher will get the SRI map separately in Task 16.)

- [ ] **Step 5: Run all web_recon tests to verify no regressions**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_parser_sri.py tests/test_web_recon_*.py -v`

Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add backend/app/scanning/web_recon.py backend/tests/test_web_libraries_parser_sri.py
git commit -m "scanning: parse_html_assets returns SRI map alongside scripts + links"
```

---

### Task 10: Matcher — URI extractor

**Files:**
- Create: `backend/app/scanning/web_libraries.py`
- Test: `backend/tests/test_web_libraries_matcher.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_web_libraries_matcher.py`:

```python
import json
import os
from app.scanning.web_libraries import match_web_libraries, WebLibraryMatch


_FALLBACK = json.load(open(
    os.path.join(os.path.dirname(__file__), "..", "app", "scanning", "retire_js_fallback.json")
))


def _obs(script_srcs=None, link_hrefs=None):
    from app.scanning.web_recon import RawObservation
    return RawObservation(
        headers=[], tls_issuer=None,
        script_srcs=script_srcs or [], link_hrefs=link_hrefs or [],
        cookie_names=[],
    )


def test_uri_extractor_jquery_from_cdn():
    obs = _obs(script_srcs=["https://code.jquery.com/jquery-3.6.0.min.js"])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert len(matches) == 1
    m = matches[0]
    assert m.library_name == "jquery"
    assert m.version == "3.6.0"
    assert m.source_url == "https://code.jquery.com/jquery-3.6.0.min.js"


def test_no_match_returns_empty():
    obs = _obs(script_srcs=["https://example.com/analytics/random-tracker.js"])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert matches == []


def test_dedupe_same_lib_same_version_keeps_first_url():
    obs = _obs(script_srcs=[
        "https://code.jquery.com/jquery-3.6.0.min.js",
        "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js",
    ])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert len(matches) == 1
    assert matches[0].source_url == "https://code.jquery.com/jquery-3.6.0.min.js"


def test_link_href_css_detection():
    obs = _obs(link_hrefs=[
        "https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css",
    ])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert any(m.library_name == "bootstrap" and m.version == "3.3.7" for m in matches)
```

- [ ] **Step 2: Run test — expect ImportError**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_matcher.py -v`

Expected: ImportError on `app.scanning.web_libraries`.

- [ ] **Step 3: Create the matcher module**

Create `backend/app/scanning/web_libraries.py`:

```python
from __future__ import annotations
import logging
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class WebLibraryMatch:
    library_name: str
    version: str | None
    source_url: str
    has_sri: bool
    is_self_hosted: bool


def _host_matches(url: str, asset_host: str) -> bool:
    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    base = (asset_host or "").lower().removeprefix("www.")
    if not host or not base:
        return False
    return host == base or host.endswith("." + base)


def _try_extractors(url: str, extractors: dict) -> str | None:
    for pattern in extractors.get("uri", []) or []:
        try:
            m = re.search(pattern, url)
        except re.error:
            continue
        if m and m.groups():
            return m.group(1)
    path_basename = urlsplit(url).path.rsplit("/", 1)[-1]
    for pattern in extractors.get("filename", []) or []:
        try:
            m = re.search(pattern, path_basename)
        except re.error:
            continue
        if m and m.groups():
            return m.group(1)
    return None


def match_web_libraries(
    obs,                         # app.scanning.web_recon.RawObservation
    asset_host: str,
    sri_map: dict[str, bool],
    db: dict,
) -> list[WebLibraryMatch]:
    candidates: list[str] = list(obs.script_srcs) + list(obs.link_hrefs)
    seen: set[tuple[str, str | None]] = set()
    out: list[WebLibraryMatch] = []
    for url in candidates:
        for lib_name, lib_entry in db.items():
            extractors = lib_entry.get("extractors") or {}
            version = _try_extractors(url, extractors)
            if version is None:
                # No version extracted: skip — V1 only records when we have a version
                # so the row is meaningful for vuln resolution.
                continue
            key = (lib_name.lower(), version)
            if key in seen:
                continue
            seen.add(key)
            out.append(WebLibraryMatch(
                library_name=lib_name.lower(),
                version=version,
                source_url=url,
                has_sri=bool(sri_map.get(url, False)),
                is_self_hosted=_host_matches(url, asset_host),
            ))
            break  # one library per URL
    return out
```

- [ ] **Step 4: Run test — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_matcher.py -v`

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_libraries.py backend/tests/test_web_libraries_matcher.py
git commit -m "scanning: web_libraries matcher (URI + filename extractors + dedup)"
```

---

### Task 11: Matcher — self-host + SRI flagging

**Files:**
- Test: `backend/tests/test_web_libraries_matcher.py` (extend)

- [ ] **Step 1: Add tests for self-host + SRI flags**

Append to `backend/tests/test_web_libraries_matcher.py`:

```python
def test_self_hosted_when_url_host_equals_asset_host():
    obs = _obs(script_srcs=["https://example.com/assets/jquery-3.6.0.min.js"])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert len(matches) == 1
    assert matches[0].is_self_hosted is True


def test_self_hosted_when_url_is_subdomain_of_asset_host():
    obs = _obs(script_srcs=["https://static.example.com/assets/jquery-3.6.0.min.js"])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert matches[0].is_self_hosted is True


def test_not_self_hosted_when_cross_origin():
    obs = _obs(script_srcs=["https://code.jquery.com/jquery-3.6.0.min.js"])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={}, db=_FALLBACK)
    assert matches[0].is_self_hosted is False


def test_has_sri_true_when_present_in_map():
    url = "https://code.jquery.com/jquery-3.6.0.min.js"
    obs = _obs(script_srcs=[url])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={url: True}, db=_FALLBACK)
    assert matches[0].has_sri is True


def test_has_sri_false_when_absent_or_false():
    url = "https://code.jquery.com/jquery-3.6.0.min.js"
    obs = _obs(script_srcs=[url])
    matches = match_web_libraries(obs, asset_host="example.com", sri_map={url: False}, db=_FALLBACK)
    assert matches[0].has_sri is False
```

- [ ] **Step 2: Run tests — expect PASS (already implemented in Task 10)**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_matcher.py -v`

Expected: 9 passed.

If any fail, the matcher's `_host_matches` or `sri_map.get` logic is wrong — fix in `web_libraries.py` until green.

- [ ] **Step 3: Commit**

```bash
git add backend/tests/test_web_libraries_matcher.py
git commit -m "test: matcher self-host + SRI flag coverage"
```

---

### Task 12: Vulnerability resolver

**Files:**
- Modify: `backend/app/scanning/web_libraries.py`
- Test: `backend/tests/test_web_libraries_vuln_resolver.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_web_libraries_vuln_resolver.py`:

```python
import json
import os

from app.scanning.web_libraries import resolve_vulnerabilities, ResolvedVuln

_FALLBACK = json.load(open(
    os.path.join(os.path.dirname(__file__), "..", "app", "scanning", "retire_js_fallback.json")
))


def test_resolve_returns_vuln_when_version_in_range():
    vulns = resolve_vulnerabilities("jquery", "1.7.0", _FALLBACK)
    assert any(v.identifier == "CVE-2020-11022" or v.identifier == "CVE-2012-6708" for v in vulns)


def test_resolve_returns_empty_when_version_above_all_ranges():
    vulns = resolve_vulnerabilities("jquery", "99.0.0", _FALLBACK)
    assert vulns == []


def test_resolve_returns_empty_when_lib_unknown():
    vulns = resolve_vulnerabilities("totally-unknown-lib", "1.0.0", _FALLBACK)
    assert vulns == []


def test_resolve_returns_empty_when_version_is_none():
    vulns = resolve_vulnerabilities("jquery", None, _FALLBACK)
    assert vulns == []


def test_resolve_picks_severity_from_retire_entry():
    vulns = resolve_vulnerabilities("jquery", "1.8.0", _FALLBACK)
    assert all(v.severity in ("low", "medium", "high", "critical") for v in vulns)


def test_resolve_unparseable_version_returns_empty_and_does_not_raise():
    vulns = resolve_vulnerabilities("jquery", "not-a-version", _FALLBACK)
    assert vulns == []
```

- [ ] **Step 2: Run test — expect ImportError on `resolve_vulnerabilities`**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_vuln_resolver.py -v`

Expected: ImportError.

- [ ] **Step 3: Add the resolver to `web_libraries.py`**

Edit `backend/app/scanning/web_libraries.py`. Add the new import at the top:

```python
from packaging.version import InvalidVersion, Version
```

Append to the bottom of the file:

```python
@dataclass(frozen=True)
class ResolvedVuln:
    identifier: str
    severity: str           # "low" | "medium" | "high" | "critical"
    summary: str
    info_url: str | None


def _parse(v: str) -> Version | None:
    try:
        return Version(v)
    except (InvalidVersion, TypeError):
        return None


def _version_in_range(version: Version, entry: dict) -> bool:
    """Mirror Retire.js range semantics: atOrAbove inclusive, below exclusive, atOrBelow inclusive."""
    lo = entry.get("atOrAbove")
    below = entry.get("below")
    at_or_below = entry.get("atOrBelow")
    if lo is not None:
        lo_v = _parse(lo)
        if lo_v is None or version < lo_v:
            return False
    if below is not None:
        b_v = _parse(below)
        if b_v is None or version >= b_v:
            return False
    if at_or_below is not None:
        ab_v = _parse(at_or_below)
        if ab_v is None or version > ab_v:
            return False
    # An entry with no bounds matches anything (Retire.js sometimes uses this).
    return True


def _pick_identifier(entry: dict, idx: int) -> str:
    identifiers = entry.get("identifiers") or {}
    cves = identifiers.get("CVE") or []
    if cves:
        return cves[0]
    for key in ("issue", "bug", "PR", "summary"):
        val = identifiers.get(key)
        if isinstance(val, str) and val:
            return val[:50]
    return f"RETIRE-{idx}"


def _pick_summary(entry: dict) -> str:
    identifiers = entry.get("identifiers") or {}
    summary = identifiers.get("summary")
    if isinstance(summary, str) and summary:
        return summary[:500]
    return "(no summary)"


def _pick_info_url(entry: dict) -> str | None:
    info = entry.get("info") or []
    if info and isinstance(info[0], str):
        return info[0][:500]
    return None


_VALID_SEVERITIES = {"low", "medium", "high", "critical"}


def resolve_vulnerabilities(library_name: str, version: str | None, db: dict) -> list[ResolvedVuln]:
    if version is None:
        return []
    lib_entry = db.get(library_name) or db.get(library_name.lower())
    if not lib_entry:
        return []
    v = _parse(version)
    if v is None:
        log.warning("retire_js_unparseable_version lib=%s version=%s", library_name, version)
        return []
    out: list[ResolvedVuln] = []
    for idx, entry in enumerate(lib_entry.get("vulnerabilities") or []):
        if not _version_in_range(v, entry):
            continue
        severity = (entry.get("severity") or "medium").lower()
        if severity not in _VALID_SEVERITIES:
            severity = "medium"
        out.append(ResolvedVuln(
            identifier=_pick_identifier(entry, idx),
            severity=severity,
            summary=_pick_summary(entry),
            info_url=_pick_info_url(entry),
        ))
    return out
```

- [ ] **Step 4: Run test — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_vuln_resolver.py -v`

Expected: 6 passed.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_libraries.py backend/tests/test_web_libraries_vuln_resolver.py
git commit -m "scanning: resolve_vulnerabilities — Retire.js range semantics + identifier selection"
```

---

## Phase 4 — Persistence

### Task 13: `_persist_page_result` returns the new row's id

**Files:**
- Modify: `backend/app/scanning/web_recon.py`

- [ ] **Step 1: Change the return type and capture the id**

Edit `backend/app/scanning/web_recon.py:288-306`. Replace the function with:

```python
async def _persist_page_result(
    db: AsyncSession,
    scan_job_id: int,
    url: str,
    http_status: int | None,
    detections_count: int,
    screenshot_path: str | None,
    error: str | None,
) -> int:
    page = ScanPageResult(
        scan_job_id=scan_job_id,
        url=url,
        http_status=http_status,
        detections_count=detections_count,
        screenshot_path=screenshot_path,
        error=error,
        scanned_at=datetime.utcnow(),
    )
    db.add(page)
    await db.commit()
    await db.refresh(page)
    return page.id
```

- [ ] **Step 2: Existing callers ignore the return — no caller changes yet**

Confirm: the callers at lines ~493, ~522, ~531 inside `run_web_recon_async` currently call `await _persist_page_result(...)` without using the return value. That's fine — they'll be updated in Task 15.

- [ ] **Step 3: Run existing web_recon tests for regression**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_recon_*.py -v`

Expected: all pass.

- [ ] **Step 4: Commit**

```bash
git add backend/app/scanning/web_recon.py
git commit -m "scanning: _persist_page_result returns scan_page_results.id"
```

---

### Task 14: `persist_web_libraries` (upserts + vuln refresh + page appearances)

**Files:**
- Modify: `backend/app/scanning/web_libraries.py`
- Test: `backend/tests/test_web_libraries_persistence.py`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_web_libraries_persistence.py`:

```python
import json
import os
import pytest
from datetime import datetime
from sqlalchemy import select

from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus, ScanPageResult
from app.models.web_library import WebLibrary, WebLibraryVulnerability, WebLibraryPageAppearance, Severity
from app.scanning.web_libraries import WebLibraryMatch, persist_web_libraries

_FALLBACK = json.load(open(
    os.path.join(os.path.dirname(__file__), "..", "app", "scanning", "retire_js_fallback.json")
))


async def _make_asset_and_page(db):
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    job = ScanJob(asset_id=asset.id, type=ScanJobType.web_recon, status=ScanJobStatus.running)
    db.add(job)
    await db.commit()
    await db.refresh(job)
    page = ScanPageResult(
        scan_job_id=job.id, url="https://example.com/",
        http_status=200, detections_count=0,
        screenshot_path=None, error=None, scanned_at=datetime.utcnow(),
    )
    db.add(page)
    await db.commit()
    await db.refresh(page)
    return asset, page


@pytest.mark.asyncio
async def test_first_scan_inserts_library_vuln_and_appearance(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="jquery", version="1.7.0",
                        source_url="https://code.jquery.com/jquery-1.7.0.min.js",
                        has_sri=False, is_self_hosted=False)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)

    libs = (await db.execute(select(WebLibrary))).scalars().all()
    assert len(libs) == 1
    lib = libs[0]
    assert lib.library_name == "jquery"
    assert lib.version == "1.7.0"
    assert lib.is_vulnerable is True
    assert lib.severity_max == Severity.medium
    assert lib.first_seen_at == lib.last_seen_at

    vulns = (await db.execute(select(WebLibraryVulnerability))).scalars().all()
    assert len(vulns) >= 1

    appearances = (await db.execute(select(WebLibraryPageAppearance))).scalars().all()
    assert len(appearances) == 1
    assert appearances[0].scan_page_result_id == page.id


@pytest.mark.asyncio
async def test_rescan_with_same_match_advances_last_seen_only(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="jquery", version="3.6.0",
                        source_url="https://code.jquery.com/jquery-3.6.0.min.js",
                        has_sri=False, is_self_hosted=False)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    first = (await db.execute(select(WebLibrary))).scalar_one()
    first_seen = first.first_seen_at
    last_seen_before = first.last_seen_at

    # Rescan
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    libs = (await db.execute(select(WebLibrary))).scalars().all()
    assert len(libs) == 1
    assert libs[0].first_seen_at == first_seen
    assert libs[0].last_seen_at >= last_seen_before


@pytest.mark.asyncio
async def test_metadata_lookup_populates_repo_homepage(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="jquery", version="3.6.0",
                        source_url="https://code.jquery.com/jquery-3.6.0.min.js",
                        has_sri=False, is_self_hosted=False)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    lib = (await db.execute(select(WebLibrary))).scalar_one()
    assert "github.com" in (lib.repository_url or "")
    assert "jquery.com" in (lib.homepage_url or "")


@pytest.mark.asyncio
async def test_clean_library_has_no_vulns_and_severity_max_null(db):
    asset, page = await _make_asset_and_page(db)
    m = WebLibraryMatch(library_name="bootstrap", version="5.0.0",
                        source_url="https://example.com/bootstrap-5.0.0.min.js",
                        has_sri=False, is_self_hosted=True)
    await persist_web_libraries(db, asset.id, [(page.id, [m])], _FALLBACK)
    lib = (await db.execute(select(WebLibrary))).scalar_one()
    assert lib.is_vulnerable is False
    assert lib.severity_max is None
```

- [ ] **Step 2: Run tests — expect ImportError on `persist_web_libraries`**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_persistence.py -v`

Expected: ImportError.

- [ ] **Step 3: Add the persistence function**

Edit `backend/app/scanning/web_libraries.py`. Add these imports at the top:

```python
from datetime import datetime
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.web_library import (
    WebLibrary, WebLibraryVulnerability, WebLibraryPageAppearance, Severity,
)
from app.scanning import library_metadata as library_metadata_mod
```

Append the function:

```python
_SEV_RANK = {Severity.low: 1, Severity.medium: 2, Severity.high: 3, Severity.critical: 4}


def _max_severity(severities: list[str]) -> Severity | None:
    parsed = [Severity(s) for s in severities if s in _VALID_SEVERITIES]
    if not parsed:
        return None
    return max(parsed, key=lambda s: _SEV_RANK[s])


async def persist_web_libraries(
    db: AsyncSession,
    asset_id: int,
    matches_per_page: list[tuple[int, list[WebLibraryMatch]]],
    retire_db: dict,
) -> None:
    """Upsert web_libraries, refresh their vulns, and link page appearances.

    matches_per_page: list of (scan_page_result_id, [WebLibraryMatch, ...]).
    """
    now = datetime.utcnow()

    # Flatten + group matches by (library_name, version) for upsert.
    grouped: dict[tuple[str, str | None], list[tuple[int, WebLibraryMatch]]] = {}
    for page_id, matches in matches_per_page:
        for m in matches:
            key = (m.library_name, m.version)
            grouped.setdefault(key, []).append((page_id, m))

    for (name, version), pairs in grouped.items():
        first_pair = pairs[0]
        first_match = first_pair[1]
        display_name, repo, homepage = library_metadata_mod.lookup(name)

        # Upsert parent row
        existing = (await db.execute(
            select(WebLibrary).where(
                WebLibrary.asset_id == asset_id,
                WebLibrary.library_name == name,
                WebLibrary.version == version,
            )
        )).scalar_one_or_none()

        if existing is None:
            lib = WebLibrary(
                asset_id=asset_id,
                library_name=name,
                version=version,
                repository_url=repo,
                homepage_url=homepage,
                is_self_hosted=first_match.is_self_hosted,
                has_sri=first_match.has_sri,
                source_url=first_match.source_url[:1000],
                is_vulnerable=False,
                severity_max=None,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(lib)
            await db.flush()
        else:
            existing.last_seen_at = now
            # Refresh posture flags on every scan — the world changes.
            existing.has_sri = first_match.has_sri
            existing.is_self_hosted = first_match.is_self_hosted
            existing.source_url = first_match.source_url[:1000]
            lib = existing

        # Refresh vulns: delete-then-insert
        await db.execute(
            delete(WebLibraryVulnerability).where(WebLibraryVulnerability.web_library_id == lib.id)
        )
        resolved = resolve_vulnerabilities(name, version, retire_db)
        for r in resolved:
            db.add(WebLibraryVulnerability(
                web_library_id=lib.id,
                identifier=r.identifier[:50],
                severity=Severity(r.severity),
                summary=r.summary,
                info_url=r.info_url,
            ))
        lib.is_vulnerable = len(resolved) > 0
        lib.severity_max = _max_severity([r.severity for r in resolved])

        # Upsert per-page appearances
        for page_id, _m in pairs:
            ap = (await db.execute(
                select(WebLibraryPageAppearance).where(
                    WebLibraryPageAppearance.web_library_id == lib.id,
                    WebLibraryPageAppearance.scan_page_result_id == page_id,
                )
            )).scalar_one_or_none()
            if ap is None:
                db.add(WebLibraryPageAppearance(
                    web_library_id=lib.id,
                    scan_page_result_id=page_id,
                    first_seen_at=now,
                    last_seen_at=now,
                ))
            else:
                ap.last_seen_at = now

    await db.commit()
```

- [ ] **Step 4: Run tests — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_persistence.py -v`

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanning/web_libraries.py backend/tests/test_web_libraries_persistence.py
git commit -m "scanning: persist_web_libraries — upsert + vuln refresh + page appearances"
```

---

## Phase 5 — Scanner integration

### Task 15: Wire matcher + persistence into `run_web_recon_async`

**Files:**
- Modify: `backend/app/scanning/web_recon.py`

- [ ] **Step 1: Add imports near the top**

Edit `backend/app/scanning/web_recon.py`. Add to the existing imports block:

```python
import redis.asyncio as aioredis
from app.scanning.web_libraries import match_web_libraries, persist_web_libraries
from app.scanning.retire_cache import get_retire_db
from app.config import get_settings as _get_settings_for_redis
```

(The existing `_get_settings` alias is already imported at module top; if so, reuse it instead.)

- [ ] **Step 2: Capture SRI map in `build_observation_from_response`**

The current `build_observation_from_response` discards SRI. Modify the helper to also return the SRI dict so the orchestrator can pass it into the matcher.

Replace `build_observation_from_response` with:

```python
def build_observation_from_response(
    resp: httpx.Response,
    tls_issuer: str | None,
) -> tuple[RawObservation, dict[str, bool]]:
    headers: list[tuple[str, str]] = list(resp.headers.multi_items())
    body = resp.text or ""
    scripts, links, sri = parse_html_assets(body) if body else ([], [], {})
    cookies = _cookie_names_from_headers(resp.headers)
    obs = RawObservation(
        headers=headers,
        tls_issuer=tls_issuer,
        script_srcs=scripts,
        link_hrefs=links,
        cookie_names=cookies,
    )
    return obs, sri
```

Any existing callers that did `obs = build_observation_from_response(resp, tls_issuer)` need to be updated to `obs, sri = build_observation_from_response(resp, tls_issuer)`. There are two callers inside `run_web_recon_async` — both are rewritten in Step 4 below.

- [ ] **Step 3: Helper to get a Redis client inside the worker**

Add this near the top of `web_recon.py` (after the existing helpers):

```python
def _make_redis() -> aioredis.Redis:
    return aioredis.from_url(_get_settings().redis_url, decode_responses=True)
```

- [ ] **Step 4: Replace the body of `run_web_recon_async`**

Replace the section from `# ── main page ────…` down to the end of the function (everything after `await db.commit()` that starts the try block) with the version below. This adds: SRI capture, matcher per page, page_id collection, and a final `persist_web_libraries` call before the existing per-asset wrap-up.

Find this current block in `web_recon.py` (around line 478 onward):

```python
        ua = {"User-Agent": "CCC-Recon/0.1"}
        fps = _fingerprints()
        all_detections: list[Detection] = []

        # ── main page ─────────────────────────────────────────────────────────
        resp = await http.get(url, follow_redirects=True, timeout=10.0, headers=ua)
        tls_issuer = await fetch_tls_issuer(url)
        obs_static = build_observation_from_response(resp, tls_issuer)

        shot_path = _screenshot_path(scan_job_id, 0)
        dynamic_scripts, shot_ok = await fetch_with_playwright(str(resp.url), shot_path)
        obs = _merge_dynamic_scripts(obs_static, dynamic_scripts)
        main_dets = match_fingerprints(obs, fps)
        all_detections.extend(main_dets)

        await _persist_page_result(
            db, scan_job_id, str(resp.url),
            resp.status_code, len(main_dets),
            shot_path if shot_ok else None, None,
        )
```

Replace with:

```python
        ua = {"User-Agent": "CCC-Recon/0.1"}
        fps = _fingerprints()
        all_detections: list[Detection] = []
        web_lib_matches_per_page: list[tuple[int, list]] = []

        redis_client = _make_redis()
        retire_db = await get_retire_db(redis_client)
        asset_host = (urlsplit(url).hostname or "").lower().removeprefix("www.")

        # ── main page ─────────────────────────────────────────────────────────
        resp = await http.get(url, follow_redirects=True, timeout=10.0, headers=ua)
        tls_issuer = await fetch_tls_issuer(url)
        obs_static, sri = build_observation_from_response(resp, tls_issuer)

        shot_path = _screenshot_path(scan_job_id, 0)
        dynamic_scripts, shot_ok = await fetch_with_playwright(str(resp.url), shot_path)
        obs = _merge_dynamic_scripts(obs_static, dynamic_scripts)
        main_dets = match_fingerprints(obs, fps)
        all_detections.extend(main_dets)

        page_id = await _persist_page_result(
            db, scan_job_id, str(resp.url),
            resp.status_code, len(main_dets),
            shot_path if shot_ok else None, None,
        )
        web_lib_matches_per_page.append(
            (page_id, match_web_libraries(obs, asset_host, sri, retire_db))
        )
```

Find the corresponding crawled-subpage loop a little further down:

```python
        for idx, extra_url in enumerate(extra_urls, 1):
            try:
                extra_resp = await http.get(extra_url, follow_redirects=True, timeout=10.0, headers=ua)
                extra_host = urlsplit(extra_url).hostname or ""
                if extra_host not in tls_cache:
                    tls_cache[extra_host] = await fetch_tls_issuer(extra_url)
                extra_obs_static = build_observation_from_response(extra_resp, tls_cache[extra_host])

                shot_path = _screenshot_path(scan_job_id, idx)
                dyn_scripts, shot_ok = await fetch_with_playwright(str(extra_resp.url), shot_path)
                extra_obs = _merge_dynamic_scripts(extra_obs_static, dyn_scripts)
                page_dets = match_fingerprints(extra_obs, fps)
                all_detections.extend(page_dets)

                await _persist_page_result(
                    db, scan_job_id, str(extra_resp.url),
                    extra_resp.status_code, len(page_dets),
                    shot_path if shot_ok else None, None,
                )
                log.info("crawled_page url=%s status=%s detections=%d dynamic_scripts=%d",
                         extra_url, extra_resp.status_code, len(page_dets), len(dyn_scripts))
            except Exception as exc:
                log.warning("subpage_fetch_failed url=%s err=%s", extra_url, exc)
                await _persist_page_result(db, scan_job_id, extra_url, None, 0, None, str(exc))
```

Replace with:

```python
        for idx, extra_url in enumerate(extra_urls, 1):
            try:
                extra_resp = await http.get(extra_url, follow_redirects=True, timeout=10.0, headers=ua)
                extra_host = urlsplit(extra_url).hostname or ""
                if extra_host not in tls_cache:
                    tls_cache[extra_host] = await fetch_tls_issuer(extra_url)
                extra_obs_static, extra_sri = build_observation_from_response(extra_resp, tls_cache[extra_host])

                shot_path = _screenshot_path(scan_job_id, idx)
                dyn_scripts, shot_ok = await fetch_with_playwright(str(extra_resp.url), shot_path)
                extra_obs = _merge_dynamic_scripts(extra_obs_static, dyn_scripts)
                page_dets = match_fingerprints(extra_obs, fps)
                all_detections.extend(page_dets)

                page_id = await _persist_page_result(
                    db, scan_job_id, str(extra_resp.url),
                    extra_resp.status_code, len(page_dets),
                    shot_path if shot_ok else None, None,
                )
                web_lib_matches_per_page.append(
                    (page_id, match_web_libraries(extra_obs, asset_host, extra_sri, retire_db))
                )
                log.info("crawled_page url=%s status=%s detections=%d dynamic_scripts=%d",
                         extra_url, extra_resp.status_code, len(page_dets), len(dyn_scripts))
            except Exception as exc:
                log.warning("subpage_fetch_failed url=%s err=%s", extra_url, exc)
                await _persist_page_result(db, scan_job_id, extra_url, None, 0, None, str(exc))
```

After the existing `await persist_detections(db, ...)` line near the end of the try block, add the web-libraries persistence call:

```python
        await persist_web_libraries(db, asset_id, web_lib_matches_per_page, retire_db)
        await redis_client.aclose()
```

- [ ] **Step 5: Run existing tests for regression**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_recon_*.py tests/test_web_libraries_*.py -v`

Expected: all pass. If any `build_observation_from_response` test fails because it expected one return value, update the test to unpack the new tuple.

- [ ] **Step 6: Commit**

```bash
git add backend/app/scanning/web_recon.py
git commit -m "scanning: wire web_libraries matcher + persistence into run_web_recon_async"
```

---

## Phase 6 — API

### Task 16: Pydantic schemas

**Files:**
- Create: `backend/app/schemas/web_library.py`

- [ ] **Step 1: Create the schema file**

Create `backend/app/schemas/web_library.py`:

```python
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class WebLibraryVulnOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    identifier: str
    severity: str
    summary: str
    info_url: str | None = None


class WebLibraryPageAppearanceOut(BaseModel):
    url: str
    first_seen_at: datetime
    last_seen_at: datetime


class WebLibraryOut(BaseModel):
    """Deep shape for drawer and single-row detail."""
    model_config = ConfigDict(from_attributes=True)
    id: int
    library_name: str
    display_name: str
    version: str | None
    repository_url: str | None
    homepage_url: str | None
    is_self_hosted: bool
    has_sri: bool
    source_url: str
    is_vulnerable: bool
    severity_max: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    vulnerabilities: list[WebLibraryVulnOut] = []
    page_appearances: list[WebLibraryPageAppearanceOut] = []


class WebLibraryAssetSummary(BaseModel):
    id: int
    name: str
    url: str | None


class WebLibraryListItem(BaseModel):
    """Flat shape for global list table."""
    id: int
    asset: WebLibraryAssetSummary
    library_name: str
    display_name: str
    version: str | None
    is_vulnerable: bool
    severity_max: str | None
    vulnerability_count: int
    is_self_hosted: bool
    has_sri: bool
    last_seen_at: datetime


class WebLibraryListResponse(BaseModel):
    items: list[WebLibraryListItem]
    total: int
    page: int
    page_size: int


class WebLibrariesForAssetResponse(BaseModel):
    libraries: list[WebLibraryOut]
```

- [ ] **Step 2: Smoke-check schemas import cleanly**

Run: `cd backend && PYTHONPATH=. .venv/bin/python -c "from app.schemas.web_library import WebLibraryOut, WebLibraryListResponse; print('ok')"`

Expected: `ok`

- [ ] **Step 3: Commit**

```bash
git add backend/app/schemas/web_library.py
git commit -m "schemas: web library out/list/response shapes"
```

---

### Task 17: `GET /assets/{id}/web-libraries` (drawer endpoint)

**Files:**
- Modify: `backend/app/api/v1/assets.py`
- Test: `backend/tests/test_web_libraries_routes_per_asset.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_web_libraries_routes_per_asset.py`:

```python
import pytest
from datetime import datetime
from sqlalchemy import select

from app.models.asset import Asset, AssetType, AssetStatus
from app.models.web_library import WebLibrary, WebLibraryVulnerability, Severity


async def _seed(db, asset, name, version, severity_max=None, vulns=None):
    lib = WebLibrary(
        asset_id=asset.id, library_name=name, version=version,
        repository_url=None, homepage_url=None,
        is_self_hosted=False, has_sri=False,
        source_url=f"https://cdn.example.com/{name}-{version}.js",
        is_vulnerable=bool(vulns), severity_max=severity_max,
        first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow(),
    )
    db.add(lib)
    await db.flush()
    for v in (vulns or []):
        db.add(WebLibraryVulnerability(
            web_library_id=lib.id, identifier=v["id"],
            severity=Severity(v["sev"]), summary=v["sum"],
        ))
    await db.commit()


@pytest.mark.asyncio
async def test_returns_sorted_libraries_vulnerable_first(db, admin_token, client):
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset); await db.commit(); await db.refresh(asset)
    await _seed(db, asset, "react", "18.2.0")
    await _seed(db, asset, "jquery", "1.7.0", severity_max=Severity.medium,
                vulns=[{"id": "CVE-2020-11022", "sev": "medium", "sum": "XSS in jQuery"}])

    resp = await client.get(
        f"/api/v1/assets/{asset.id}/web-libraries",
        cookies={"session": admin_token},
    )
    assert resp.status_code == 200
    body = resp.json()
    names = [l["library_name"] for l in body["libraries"]]
    assert names[0] == "jquery"  # vulnerable first
    assert names[1] == "react"


@pytest.mark.asyncio
async def test_unknown_asset_returns_404(db, admin_token, client):
    resp = await client.get(
        "/api/v1/assets/99999/web-libraries",
        cookies={"session": admin_token},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_requires_auth(db, client):
    asset = Asset(name="example.com", url="https://example.com",
                  type=AssetType.domain, status=AssetStatus.active)
    db.add(asset); await db.commit(); await db.refresh(asset)
    resp = await client.get(f"/api/v1/assets/{asset.id}/web-libraries")
    assert resp.status_code in (401, 403)
```

- [ ] **Step 2: Run test — expect 404 from the framework (no route yet) which the assert mistakes for "Asset not found"**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_routes_per_asset.py -v`

Expected: the route-not-registered case returns 404, the assertion may incidentally pass for one test but the sort test will fail because the JSON shape is wrong. Use these failures as confirmation the route doesn't exist.

- [ ] **Step 3: Add the endpoint to `assets.py`**

Edit `backend/app/api/v1/assets.py`. Add imports:

```python
from app.models.web_library import WebLibrary, Severity
from app.scanning.library_metadata import lookup as lookup_library_metadata
from app.schemas.web_library import (
    WebLibrariesForAssetResponse, WebLibraryOut, WebLibraryVulnOut, WebLibraryPageAppearanceOut,
)
from sqlalchemy.orm import selectinload
```

Add the endpoint at the end of the file:

```python
_SEV_RANK = {None: 0, Severity.low: 1, Severity.medium: 2, Severity.high: 3, Severity.critical: 4}


@router.get("/{asset_id}/web-libraries", response_model=WebLibrariesForAssetResponse)
async def list_asset_web_libraries(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    asset = (await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
    )).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    rows = (await db.execute(
        select(WebLibrary)
        .where(WebLibrary.asset_id == asset_id)
        .options(
            selectinload(WebLibrary.vulnerabilities),
            selectinload(WebLibrary.page_appearances),
        )
    )).scalars().all()

    # Resolve scan_page_result_id -> url for page_appearances
    from app.models.asset import ScanPageResult
    page_ids = {ap.scan_page_result_id for r in rows for ap in r.page_appearances}
    url_by_page_id: dict[int, str] = {}
    if page_ids:
        page_rows = (await db.execute(
            select(ScanPageResult.id, ScanPageResult.url).where(ScanPageResult.id.in_(page_ids))
        )).all()
        url_by_page_id = {pid: url for pid, url in page_rows}

    def to_out(lib: WebLibrary) -> WebLibraryOut:
        display_name, _repo, _hp = lookup_library_metadata(lib.library_name)
        return WebLibraryOut(
            id=lib.id,
            library_name=lib.library_name,
            display_name=display_name,
            version=lib.version,
            repository_url=lib.repository_url,
            homepage_url=lib.homepage_url,
            is_self_hosted=lib.is_self_hosted,
            has_sri=lib.has_sri,
            source_url=lib.source_url,
            is_vulnerable=lib.is_vulnerable,
            severity_max=lib.severity_max.value if lib.severity_max else None,
            first_seen_at=lib.first_seen_at,
            last_seen_at=lib.last_seen_at,
            vulnerabilities=[
                WebLibraryVulnOut(
                    identifier=v.identifier, severity=v.severity.value,
                    summary=v.summary, info_url=v.info_url,
                )
                for v in lib.vulnerabilities
            ],
            page_appearances=[
                WebLibraryPageAppearanceOut(
                    url=url_by_page_id.get(ap.scan_page_result_id, ""),
                    first_seen_at=ap.first_seen_at,
                    last_seen_at=ap.last_seen_at,
                )
                for ap in lib.page_appearances
                if url_by_page_id.get(ap.scan_page_result_id)
            ],
        )

    libs_out = [to_out(r) for r in rows]
    libs_out.sort(key=lambda l: (
        -_SEV_RANK[Severity(l.severity_max) if l.severity_max else None],
        l.display_name.lower(),
    ))
    return WebLibrariesForAssetResponse(libraries=libs_out)
```

- [ ] **Step 4: Run tests — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_routes_per_asset.py -v`

Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/v1/assets.py backend/tests/test_web_libraries_routes_per_asset.py
git commit -m "api: GET /assets/{id}/web-libraries — drawer endpoint, sorted vulnerable-first"
```

---

### Task 18: Global `GET /web-libraries` router + filters + pagination

**Files:**
- Create: `backend/app/api/v1/web_libraries.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_web_libraries_routes_global.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_web_libraries_routes_global.py`:

```python
import pytest
from datetime import datetime

from app.models.asset import Asset, AssetType, AssetStatus
from app.models.web_library import WebLibrary, WebLibraryVulnerability, Severity


async def _make_asset(db, name):
    a = Asset(name=name, url=f"https://{name}", type=AssetType.domain, status=AssetStatus.active)
    db.add(a); await db.commit(); await db.refresh(a)
    return a


async def _seed_lib(db, asset, name, version, sev=None, vuln_count=0):
    lib = WebLibrary(
        asset_id=asset.id, library_name=name, version=version,
        is_self_hosted=False, has_sri=False,
        source_url=f"https://cdn.example.com/{name}-{version}.js",
        is_vulnerable=bool(sev), severity_max=sev,
        first_seen_at=datetime.utcnow(), last_seen_at=datetime.utcnow(),
    )
    db.add(lib); await db.flush()
    for i in range(vuln_count):
        db.add(WebLibraryVulnerability(
            web_library_id=lib.id, identifier=f"CVE-2020-{i:04d}",
            severity=sev or Severity.medium, summary="seeded",
        ))
    await db.commit()


@pytest.mark.asyncio
async def test_global_list_paginates(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    for i in range(75):
        await _seed_lib(db, asset, f"lib-{i:02d}", "1.0.0")
    resp = await client.get("/api/v1/web-libraries", cookies={"session": admin_token})
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 75
    assert body["page"] == 1
    assert body["page_size"] == 50
    assert len(body["items"]) == 50

    resp2 = await client.get("/api/v1/web-libraries?page=2", cookies={"session": admin_token})
    assert len(resp2.json()["items"]) == 25


@pytest.mark.asyncio
async def test_filter_vulnerable_only(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    await _seed_lib(db, asset, "clean", "1.0.0")
    await _seed_lib(db, asset, "bad",   "1.0.0", sev=Severity.high, vuln_count=2)
    resp = await client.get("/api/v1/web-libraries?vulnerable=true", cookies={"session": admin_token})
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["library_name"] == "bad"
    assert body["items"][0]["vulnerability_count"] == 2


@pytest.mark.asyncio
async def test_filter_severity_csv(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    await _seed_lib(db, asset, "low",  "1.0", sev=Severity.low,    vuln_count=1)
    await _seed_lib(db, asset, "med",  "1.0", sev=Severity.medium, vuln_count=1)
    await _seed_lib(db, asset, "high", "1.0", sev=Severity.high,   vuln_count=1)
    await _seed_lib(db, asset, "crit", "1.0", sev=Severity.critical, vuln_count=1)
    resp = await client.get("/api/v1/web-libraries?severity=critical,high", cookies={"session": admin_token})
    body = resp.json()
    names = sorted(i["library_name"] for i in body["items"])
    assert names == ["crit", "high"]


@pytest.mark.asyncio
async def test_filter_library_name_and_asset_id(db, admin_token, client):
    a1 = await _make_asset(db, "a.example.com")
    a2 = await _make_asset(db, "b.example.com")
    await _seed_lib(db, a1, "jquery", "1.0.0")
    await _seed_lib(db, a2, "jquery", "2.0.0")
    await _seed_lib(db, a1, "react",  "18.0.0")

    resp = await client.get("/api/v1/web-libraries?library_name=jquery", cookies={"session": admin_token})
    assert resp.json()["total"] == 2

    resp2 = await client.get(f"/api/v1/web-libraries?asset_id={a1.id}", cookies={"session": admin_token})
    assert resp2.json()["total"] == 2


@pytest.mark.asyncio
async def test_page_size_clamped(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    for i in range(5):
        await _seed_lib(db, asset, f"lib-{i}", "1.0.0")
    resp = await client.get("/api/v1/web-libraries?page_size=999", cookies={"session": admin_token})
    assert resp.json()["page_size"] == 200


@pytest.mark.asyncio
async def test_single_row_detail(db, admin_token, client):
    asset = await _make_asset(db, "example.com")
    await _seed_lib(db, asset, "jquery", "3.6.0", sev=Severity.medium, vuln_count=1)
    lib_row = (await db.execute(
        __import__("sqlalchemy").text("SELECT id FROM web_libraries LIMIT 1")
    )).first()
    lib_id = lib_row[0]

    resp = await client.get(f"/api/v1/web-libraries/{lib_id}", cookies={"session": admin_token})
    assert resp.status_code == 200
    body = resp.json()
    assert body["library_name"] == "jquery"
    assert len(body["vulnerabilities"]) == 1


@pytest.mark.asyncio
async def test_single_row_404(db, admin_token, client):
    resp = await client.get("/api/v1/web-libraries/99999", cookies={"session": admin_token})
    assert resp.status_code == 404
```

- [ ] **Step 2: Run test — expect 404 (route not registered)**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_routes_global.py -v`

Expected: most tests fail with 404 (route not registered).

- [ ] **Step 3: Create the router**

Create `backend/app/api/v1/web_libraries.py`:

```python
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.models.asset import Asset, ScanPageResult
from app.models.user import User
from app.models.web_library import WebLibrary, WebLibraryVulnerability, Severity
from app.auth.middleware import get_current_user
from app.scanning.library_metadata import lookup as lookup_library_metadata
from app.schemas.web_library import (
    WebLibraryListResponse, WebLibraryListItem, WebLibraryAssetSummary,
    WebLibraryOut, WebLibraryVulnOut, WebLibraryPageAppearanceOut,
)

router = APIRouter(prefix="/web-libraries", tags=["web-libraries"])

_VALID_SEVERITIES = {"low", "medium", "high", "critical"}


@router.get("", response_model=WebLibraryListResponse)
async def list_web_libraries(
    vulnerable: bool | None = Query(default=None),
    library_name: str | None = Query(default=None),
    severity: str | None = Query(default=None, description="csv of severities"),
    asset_id: int | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    page_size = min(page_size, 200)

    q = select(WebLibrary).join(Asset, Asset.id == WebLibrary.asset_id)
    count_q = select(func.count(WebLibrary.id)).join(Asset, Asset.id == WebLibrary.asset_id)

    if vulnerable is not None:
        q = q.where(WebLibrary.is_vulnerable.is_(vulnerable))
        count_q = count_q.where(WebLibrary.is_vulnerable.is_(vulnerable))
    if library_name:
        q = q.where(WebLibrary.library_name.ilike(f"%{library_name.lower()}%"))
        count_q = count_q.where(WebLibrary.library_name.ilike(f"%{library_name.lower()}%"))
    if asset_id is not None:
        q = q.where(WebLibrary.asset_id == asset_id)
        count_q = count_q.where(WebLibrary.asset_id == asset_id)
    if severity:
        sev_list = [s.strip().lower() for s in severity.split(",") if s.strip().lower() in _VALID_SEVERITIES]
        if sev_list:
            sev_enums = [Severity(s) for s in sev_list]
            q = q.where(WebLibrary.severity_max.in_(sev_enums))
            count_q = count_q.where(WebLibrary.severity_max.in_(sev_enums))

    q = q.order_by(WebLibrary.last_seen_at.desc())
    q = q.offset((page - 1) * page_size).limit(page_size)

    rows = (await db.execute(q.options(selectinload(WebLibrary.vulnerabilities)))).scalars().all()
    total = (await db.execute(count_q)).scalar_one()

    # Hydrate asset summary
    asset_ids = {r.asset_id for r in rows}
    assets_by_id = {}
    if asset_ids:
        a_rows = (await db.execute(select(Asset).where(Asset.id.in_(asset_ids)))).scalars().all()
        assets_by_id = {a.id: a for a in a_rows}

    items: list[WebLibraryListItem] = []
    for r in rows:
        display_name, _repo, _hp = lookup_library_metadata(r.library_name)
        a = assets_by_id.get(r.asset_id)
        items.append(WebLibraryListItem(
            id=r.id,
            asset=WebLibraryAssetSummary(
                id=a.id if a else r.asset_id,
                name=a.name if a else "(unknown)",
                url=a.url if a else None,
            ),
            library_name=r.library_name,
            display_name=display_name,
            version=r.version,
            is_vulnerable=r.is_vulnerable,
            severity_max=r.severity_max.value if r.severity_max else None,
            vulnerability_count=len(r.vulnerabilities),
            is_self_hosted=r.is_self_hosted,
            has_sri=r.has_sri,
            last_seen_at=r.last_seen_at,
        ))
    return WebLibraryListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{web_library_id}", response_model=WebLibraryOut)
async def get_web_library(
    web_library_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    lib = (await db.execute(
        select(WebLibrary)
        .where(WebLibrary.id == web_library_id)
        .options(
            selectinload(WebLibrary.vulnerabilities),
            selectinload(WebLibrary.page_appearances),
        )
    )).scalar_one_or_none()
    if not lib:
        raise HTTPException(status_code=404, detail="Web library not found")

    page_ids = {ap.scan_page_result_id for ap in lib.page_appearances}
    url_by_page_id: dict[int, str] = {}
    if page_ids:
        page_rows = (await db.execute(
            select(ScanPageResult.id, ScanPageResult.url).where(ScanPageResult.id.in_(page_ids))
        )).all()
        url_by_page_id = {pid: url for pid, url in page_rows}

    display_name, _repo, _hp = lookup_library_metadata(lib.library_name)
    return WebLibraryOut(
        id=lib.id,
        library_name=lib.library_name,
        display_name=display_name,
        version=lib.version,
        repository_url=lib.repository_url,
        homepage_url=lib.homepage_url,
        is_self_hosted=lib.is_self_hosted,
        has_sri=lib.has_sri,
        source_url=lib.source_url,
        is_vulnerable=lib.is_vulnerable,
        severity_max=lib.severity_max.value if lib.severity_max else None,
        first_seen_at=lib.first_seen_at,
        last_seen_at=lib.last_seen_at,
        vulnerabilities=[
            WebLibraryVulnOut(
                identifier=v.identifier, severity=v.severity.value,
                summary=v.summary, info_url=v.info_url,
            )
            for v in lib.vulnerabilities
        ],
        page_appearances=[
            WebLibraryPageAppearanceOut(
                url=url_by_page_id.get(ap.scan_page_result_id, ""),
                first_seen_at=ap.first_seen_at,
                last_seen_at=ap.last_seen_at,
            )
            for ap in lib.page_appearances
            if url_by_page_id.get(ap.scan_page_result_id)
        ],
    )
```

- [ ] **Step 4: Mount the router in `main.py`**

Edit `backend/app/main.py`. Find the existing `/api/v1` aggregator (the section that does `app.include_router(...)` for the v1 routers). Add:

```python
from app.api.v1 import web_libraries as web_libraries_router
# ...
v1_router.include_router(web_libraries_router.router)
```

(If the file uses a different aggregator name or pattern, mirror what `vendors.py` / `assets.py` do.)

- [ ] **Step 5: Run tests — expect PASS**

Run: `cd backend && PYTHONPATH=. .venv/bin/pytest tests/test_web_libraries_routes_global.py -v`

Expected: 7 passed.

- [ ] **Step 6: Commit**

```bash
git add backend/app/api/v1/web_libraries.py backend/app/main.py backend/tests/test_web_libraries_routes_global.py
git commit -m "api: GET /web-libraries (filters + pagination) and GET /web-libraries/{id}"
```

---

## Phase 7 — Frontend

### Task 19: Frontend API client

**Files:**
- Create: `frontend/src/api/webLibraries.ts`

- [ ] **Step 1: Write the file**

Create `frontend/src/api/webLibraries.ts`:

```typescript
import { apiClient } from './client'

export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface WebLibraryVuln {
  identifier: string
  severity: Severity
  summary: string
  info_url: string | null
}

export interface WebLibraryPageAppearance {
  url: string
  first_seen_at: string
  last_seen_at: string
}

export interface WebLibrary {
  id: number
  library_name: string
  display_name: string
  version: string | null
  repository_url: string | null
  homepage_url: string | null
  is_self_hosted: boolean
  has_sri: boolean
  source_url: string
  is_vulnerable: boolean
  severity_max: Severity | null
  first_seen_at: string
  last_seen_at: string
  vulnerabilities: WebLibraryVuln[]
  page_appearances: WebLibraryPageAppearance[]
}

export interface WebLibraryListItem {
  id: number
  asset: { id: number; name: string; url: string | null }
  library_name: string
  display_name: string
  version: string | null
  is_vulnerable: boolean
  severity_max: Severity | null
  vulnerability_count: number
  is_self_hosted: boolean
  has_sri: boolean
  last_seen_at: string
}

export interface WebLibraryListResponse {
  items: WebLibraryListItem[]
  total: number
  page: number
  page_size: number
}

export interface WebLibraryListFilters {
  vulnerable?: boolean
  library_name?: string
  severity?: Severity[]
  asset_id?: number
  page?: number
  page_size?: number
}

export async function listWebLibrariesForAsset(assetId: number): Promise<WebLibrary[]> {
  const { data } = await apiClient.get<{ libraries: WebLibrary[] }>(`/assets/${assetId}/web-libraries`)
  return data.libraries
}

export async function listWebLibraries(filters: WebLibraryListFilters = {}): Promise<WebLibraryListResponse> {
  const params: Record<string, string | number | boolean> = {}
  if (filters.vulnerable !== undefined) params.vulnerable = filters.vulnerable
  if (filters.library_name) params.library_name = filters.library_name
  if (filters.severity && filters.severity.length) params.severity = filters.severity.join(',')
  if (filters.asset_id !== undefined) params.asset_id = filters.asset_id
  if (filters.page !== undefined) params.page = filters.page
  if (filters.page_size !== undefined) params.page_size = filters.page_size
  const { data } = await apiClient.get<WebLibraryListResponse>('/web-libraries', { params })
  return data
}

export async function getWebLibrary(id: number): Promise<WebLibrary> {
  const { data } = await apiClient.get<WebLibrary>(`/web-libraries/${id}`)
  return data
}
```

- [ ] **Step 2: Verify the file type-checks**

Run from `frontend/`: `npx tsc --noEmit src/api/webLibraries.ts`

Expected: no errors.

- [ ] **Step 3: Commit**

```bash
git add frontend/src/api/webLibraries.ts
git commit -m "frontend: webLibraries API client"
```

---

### Task 20: Web Libraries page

**Files:**
- Create: `frontend/src/pages/WebLibraries.tsx`
- Test: `frontend/src/pages/WebLibraries.test.tsx`

- [ ] **Step 1: Write the failing test**

Create `frontend/src/pages/WebLibraries.test.tsx`:

```tsx
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { WebLibraries } from './WebLibraries'
import * as api from '../api/webLibraries'

vi.mock('../api/webLibraries')

const mockList = api.listWebLibraries as ReturnType<typeof vi.fn>

beforeEach(() => {
  mockList.mockReset()
})

const fixture = {
  items: [
    {
      id: 1,
      asset: { id: 10, name: 'example.com', url: 'https://example.com' },
      library_name: 'jquery',
      display_name: 'jQuery',
      version: '1.7.0',
      is_vulnerable: true,
      severity_max: 'high' as const,
      vulnerability_count: 2,
      is_self_hosted: false,
      has_sri: false,
      last_seen_at: '2026-05-20T12:00:00Z',
    },
    {
      id: 2,
      asset: { id: 10, name: 'example.com', url: 'https://example.com' },
      library_name: 'react',
      display_name: 'React',
      version: '18.2.0',
      is_vulnerable: false,
      severity_max: null,
      vulnerability_count: 0,
      is_self_hosted: false,
      has_sri: true,
      last_seen_at: '2026-05-20T12:00:00Z',
    },
  ],
  total: 2,
  page: 1,
  page_size: 50,
}

describe('WebLibraries page', () => {
  it('renders the list from the API', async () => {
    mockList.mockResolvedValueOnce(fixture)
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByText('jQuery')).toBeInTheDocument()
      expect(screen.getByText('React')).toBeInTheDocument()
    })
  })

  it('shows vulnerability glyph only on vulnerable rows', async () => {
    mockList.mockResolvedValueOnce(fixture)
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => {
      const jqRow = screen.getByText('jQuery').closest('tr')!
      const reactRow = screen.getByText('React').closest('tr')!
      expect(jqRow.textContent).toContain('⚠')
      expect(reactRow.textContent).not.toContain('⚠')
    })
  })

  it('toggling vulnerable filter triggers a refetch with vulnerable=true', async () => {
    mockList.mockResolvedValue(fixture)
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => expect(mockList).toHaveBeenCalledTimes(1))
    fireEvent.click(screen.getByLabelText('Vulnerable only'))
    await waitFor(() => {
      const lastCall = mockList.mock.calls.at(-1)?.[0]
      expect(lastCall?.vulnerable).toBe(true)
    })
  })

  it('renders empty state when API returns no items', async () => {
    mockList.mockResolvedValueOnce({ items: [], total: 0, page: 1, page_size: 50 })
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByText(/no third-party libraries/i)).toBeInTheDocument()
    })
  })
})
```

- [ ] **Step 2: Run test — expect failure (file doesn't exist)**

Run from `frontend/`: `npm test -- WebLibraries`

Expected: import error.

- [ ] **Step 3: Create the page component**

Create `frontend/src/pages/WebLibraries.tsx`:

```tsx
import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { listWebLibraries, WebLibraryListItem, WebLibraryListResponse, Severity } from '../api/webLibraries'

const SEVERITY_COLOR: Record<Severity, string> = {
  low:      'text-slate-400',
  medium:   'text-amber-400',
  high:     'text-orange-400',
  critical: 'text-red-400',
}

function fmtAgo(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime()
  const m = Math.floor(ms / 60000)
  if (m < 60) return `${m}m ago`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h ago`
  const d = Math.floor(h / 24)
  return `${d}d ago`
}

export function WebLibraries() {
  const [params, setParams] = useSearchParams()
  const [data, setData] = useState<WebLibraryListResponse | null>(null)
  const [loading, setLoading] = useState(true)

  const filters = useMemo(() => ({
    vulnerable: params.get('vulnerable') === 'true' ? true : undefined,
    library_name: params.get('library_name') || undefined,
    severity: (params.get('severity') || '').split(',').filter(Boolean) as Severity[],
    asset_id: params.get('asset_id') ? Number(params.get('asset_id')) : undefined,
    page: params.get('page') ? Number(params.get('page')) : 1,
  }), [params])

  useEffect(() => {
    setLoading(true)
    listWebLibraries({
      vulnerable: filters.vulnerable,
      library_name: filters.library_name,
      severity: filters.severity.length ? filters.severity : undefined,
      asset_id: filters.asset_id,
      page: filters.page,
    })
      .then(setData)
      .finally(() => setLoading(false))
  }, [filters])

  function updateParam(key: string, value: string | null) {
    const next = new URLSearchParams(params)
    if (value === null || value === '') next.delete(key)
    else next.set(key, value)
    next.delete('page') // reset to page 1 on any filter change
    setParams(next)
  }

  function goToPage(p: number) {
    const next = new URLSearchParams(params)
    next.set('page', String(p))
    setParams(next)
  }

  const items = data?.items ?? []
  const total = data?.total ?? 0
  const page = data?.page ?? 1
  const pageSize = data?.page_size ?? 50
  const totalPages = Math.max(1, Math.ceil(total / pageSize))
  const hasFilters = filters.vulnerable || filters.library_name || filters.severity.length || filters.asset_id

  return (
    <div className="p-6 max-w-[1400px]">
      <h1 className="text-xl font-bold text-slate-100 mb-4">Web Libraries</h1>

      {/* Filter bar */}
      <div className="flex gap-3 mb-4 items-center">
        <input
          aria-label="Search library name"
          placeholder="Search…"
          className="bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100 w-48"
          defaultValue={filters.library_name ?? ''}
          onBlur={e => updateParam('library_name', e.target.value)}
        />
        <select
          aria-label="Severity filter"
          className="bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100"
          value={filters.severity[0] ?? ''}
          onChange={e => updateParam('severity', e.target.value || null)}
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input
            type="checkbox"
            aria-label="Vulnerable only"
            checked={filters.vulnerable === true}
            onChange={e => updateParam('vulnerable', e.target.checked ? 'true' : null)}
          />
          Vulnerable only
        </label>
        {hasFilters && (
          <button
            className="text-indigo-400 hover:text-indigo-200 text-sm"
            onClick={() => setParams(new URLSearchParams())}
          >
            Clear filters
          </button>
        )}
      </div>

      {/* Table */}
      {loading && !data ? (
        <p className="text-slate-400 text-sm">Loading…</p>
      ) : items.length === 0 ? (
        <p className="text-slate-400 text-sm">No third-party libraries match these filters.</p>
      ) : (
        <table className="w-full text-sm border-collapse">
          <thead>
            <tr className="text-left text-slate-400 border-b border-slate-800">
              <th className="py-2 px-2 w-6"></th>
              <th className="py-2 px-2">Library</th>
              <th className="py-2 px-2">Version</th>
              <th className="py-2 px-2">Asset</th>
              <th className="py-2 px-2">Posture</th>
              <th className="py-2 px-2">Vulns</th>
              <th className="py-2 px-2">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {items.map((row: WebLibraryListItem) => (
              <tr key={row.id} className="border-b border-slate-900 hover:bg-slate-900/50">
                <td className="py-2 px-2">
                  {row.is_vulnerable && row.severity_max && (
                    <span className={SEVERITY_COLOR[row.severity_max]} title={row.severity_max}>⚠</span>
                  )}
                </td>
                <td className="py-2 px-2 font-medium text-slate-100">{row.display_name}</td>
                <td className="py-2 px-2 font-mono text-xs text-slate-300">{row.version ?? '—'}</td>
                <td className="py-2 px-2 text-slate-300">{row.asset.name}</td>
                <td className="py-2 px-2 text-slate-400 text-xs">
                  {row.is_self_hosted ? 'self-host' : 'CDN'}
                  {row.has_sri ? ', SRI ✓' : ', no SRI'}
                </td>
                <td className="py-2 px-2 text-xs">
                  {row.vulnerability_count > 0
                    ? <span className={SEVERITY_COLOR[row.severity_max ?? 'medium']}>{row.vulnerability_count} {row.severity_max}</span>
                    : <span className="text-slate-500">—</span>}
                </td>
                <td className="py-2 px-2 text-slate-400 text-xs">{fmtAgo(row.last_seen_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {/* Pagination */}
      {total > 0 && (
        <div className="mt-4 flex items-center gap-4 text-sm text-slate-400">
          <button disabled={page <= 1} onClick={() => goToPage(page - 1)} className="disabled:opacity-30">◀</button>
          <span>Page {page} of {totalPages}</span>
          <button disabled={page >= totalPages} onClick={() => goToPage(page + 1)} className="disabled:opacity-30">▶</button>
          <span className="ml-2">Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, total)} of {total}</span>
        </div>
      )}
    </div>
  )
}
```

- [ ] **Step 4: Run tests — expect PASS**

Run from `frontend/`: `npm test -- WebLibraries`

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/pages/WebLibraries.tsx frontend/src/pages/WebLibraries.test.tsx
git commit -m "frontend: Web Libraries page — filters + pagination + table"
```

---

### Task 21: Route + sidebar nav

**Files:**
- Modify: `frontend/src/App.tsx`
- Modify: `frontend/src/components/Sidebar.tsx`

- [ ] **Step 1: Register the route in `App.tsx`**

Edit `frontend/src/App.tsx`. Add the import:

```typescript
import { WebLibraries } from './pages/WebLibraries'
```

Add the route inside the `<Layout />` block, between `dependencies` and `intel`:

```tsx
<Route path="web-libraries" element={<WebLibraries />} />
```

- [ ] **Step 2: Add the sidebar nav item**

Edit `frontend/src/components/Sidebar.tsx`. In the `navItems` array, insert after Dependencies:

```typescript
{ to: '/web-libraries', label: 'Web Libraries', icon: '◐' },
```

- [ ] **Step 3: Manually verify in the browser**

Start the dev server: `cd frontend && npm run dev` (host, not container — see CLAUDE.md gotcha).

Open `http://localhost:5173/web-libraries`. The page should render with the empty-state message or a list depending on whether the seed data has run.

- [ ] **Step 4: Commit**

```bash
git add frontend/src/App.tsx frontend/src/components/Sidebar.tsx
git commit -m "frontend: route + sidebar nav entry for /web-libraries"
```

---

### Task 22: Drawer — Third-Party Libraries section

**Files:**
- Modify: `frontend/src/components/assets/AssetDetailDrawer.tsx`
- Modify: `frontend/src/components/assets/AssetDetailDrawer.test.tsx`

- [ ] **Step 1: Extend the existing drawer test**

Edit `frontend/src/components/assets/AssetDetailDrawer.test.tsx`. At the top of the file, alongside the existing `vi.mock` calls for `../../api/assets`, add:

```tsx
import { listWebLibrariesForAsset } from '../../api/webLibraries'

vi.mock('../../api/webLibraries')
```

Add this describe block at the bottom of the file:

```tsx
describe('AssetDetailDrawer — Third-Party Libraries', () => {
  beforeEach(() => {
    // Reuse the mocked getAsset/listDetections/listScanJobs from the existing file.
    // Each test mocks listWebLibrariesForAsset directly.
    vi.mocked(listWebLibrariesForAsset).mockReset()
  })

  it('renders libraries returned by the API', async () => {
    vi.mocked(listWebLibrariesForAsset).mockResolvedValueOnce([
      {
        id: 1, library_name: 'jquery', display_name: 'jQuery', version: '1.7.0',
        repository_url: 'https://github.com/jquery/jquery', homepage_url: 'https://jquery.com',
        is_self_hosted: false, has_sri: false,
        source_url: 'https://code.jquery.com/jquery-1.7.0.min.js',
        is_vulnerable: true, severity_max: 'medium',
        first_seen_at: '2026-05-12T18:30:00Z', last_seen_at: '2026-05-20T18:30:00Z',
        vulnerabilities: [{
          identifier: 'CVE-2020-11022', severity: 'medium',
          summary: 'XSS in jQuery', info_url: 'https://blog.jquery.com/',
        }],
        page_appearances: [{
          url: 'https://example.com/', first_seen_at: '2026-05-12T18:30:00Z', last_seen_at: '2026-05-20T18:30:00Z',
        }],
      },
    ])

    render(<AssetDetailDrawer assetId={1} onClose={() => {}} />)

    expect(await screen.findByText('jQuery')).toBeInTheDocument()
    expect(screen.getByText('1.7.0')).toBeInTheDocument()
    const repoLink = screen.getByText('↗repo').closest('a') as HTMLAnchorElement
    expect(repoLink.href).toBe('https://github.com/jquery/jquery')
    expect(repoLink.target).toBe('_blank')
  })

  it('renders empty state when no libraries', async () => {
    vi.mocked(listWebLibrariesForAsset).mockResolvedValueOnce([])
    render(<AssetDetailDrawer assetId={1} onClose={() => {}} />)
    expect(await screen.findByText(/No third-party libraries detected/i)).toBeInTheDocument()
  })
})
```

If the existing test file does not import `render`, `screen`, `AssetDetailDrawer`, or `beforeEach`, mirror the imports already at the top of the file for the detection tests — they use the same primitives.

- [ ] **Step 2: Run tests — expect failures**

Run from `frontend/`: `npm test -- AssetDetailDrawer`

Expected: failures — section doesn't exist yet.

- [ ] **Step 3: Wire fetch + render into the drawer**

Edit `frontend/src/components/assets/AssetDetailDrawer.tsx`:

(a) Add import:

```typescript
import { listWebLibrariesForAsset, WebLibrary } from '../../api/webLibraries'
```

(b) Add a new state:

```typescript
const [libs, setLibs] = useState<WebLibrary[] | null>(null)
const [libOpen, setLibOpen] = useState<Record<number, { vulns: boolean; pages: boolean }>>({})
```

(c) Extend the existing `Promise.all` in `useEffect`:

```typescript
Promise.all([
  getAsset(assetId),
  listDetections(assetId),
  listScanJobs(assetId),
  listWebLibrariesForAsset(assetId),
])
  .then(([a, g, j, libs]) => {
    setAsset(a)
    setGroups(g)
    setJobs(j.slice(0, 5))
    setLibs(libs)
    setEditName(a.name)
    setEditStatus(a.status)
    setEditInterval(a.scan_interval_hours)
  })
```

(d) Add the rendering block after the existing Detections `<ul>` and before the "Recent Scans" `<h3>`:

```tsx
{/* Third-Party Libraries */}
<h3 className="uppercase text-xs text-slate-400 mb-2">Third-Party Libraries</h3>
{libs === null ? (
  <p className="text-slate-400 text-sm">Loading…</p>
) : libs.length === 0 ? (
  <p className="text-slate-400 text-sm mb-6">
    No third-party libraries detected. Scan is pending or no matches in the Retire.js DB.
  </p>
) : (
  <ul className="space-y-3 mb-6">
    {libs.map(lib => {
      const sevClass: Record<string, string> = {
        critical: 'bg-red-900 text-red-200',
        high:     'bg-orange-900 text-orange-200',
        medium:   'bg-amber-900 text-amber-200',
        low:      'bg-slate-700 text-slate-300',
      }
      const open = libOpen[lib.id] || { vulns: false, pages: false }
      const sourceHost = (() => {
        try { return new URL(lib.source_url).host } catch { return lib.source_url }
      })()
      return (
        <li key={lib.id} className="bg-slate-900 rounded p-3 border border-slate-800">
          <div className="flex items-center gap-2 mb-1 flex-wrap">
            {lib.is_vulnerable && lib.severity_max && (
              <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide ${sevClass[lib.severity_max]}`}>
                {lib.severity_max}
              </span>
            )}
            <span className="font-semibold">{lib.display_name}</span>
            {lib.version && <span className="text-xs font-mono text-slate-400">{lib.version}</span>}
            {lib.repository_url && (
              <a href={lib.repository_url} target="_blank" rel="noreferrer"
                 className="text-indigo-400 hover:text-indigo-200 text-xs">↗repo</a>
            )}
            {lib.homepage_url && (
              <a href={lib.homepage_url} target="_blank" rel="noreferrer"
                 className="text-indigo-400 hover:text-indigo-200 text-xs">↗site</a>
            )}
          </div>
          <div className="text-xs text-slate-500 mb-2">
            {lib.is_self_hosted ? 'self-hosted' : 'CDN'} · {sourceHost} · {lib.has_sri ? 'SRI ✓' : 'no SRI'}
          </div>
          {lib.vulnerabilities.length > 0 && (
            <div className="mb-1">
              <button
                onClick={() => setLibOpen(p => ({ ...p, [lib.id]: { ...open, vulns: !open.vulns } }))}
                className="text-amber-400 hover:text-amber-200 text-xs"
              >
                ⚠ {lib.vulnerabilities.length} known vulnerabilit{lib.vulnerabilities.length === 1 ? 'y' : 'ies'} {open.vulns ? '▲' : '▼'}
              </button>
              {open.vulns && (
                <ul className="mt-1 ml-3 text-xs space-y-1">
                  {lib.vulnerabilities.map((v, i) => (
                    <li key={i} className="text-slate-300">
                      <span className="font-mono">{v.identifier}</span> · <span className={sevClass[v.severity]?.split(' ')[1] ?? ''}>{v.severity}</span>
                      <span className="text-slate-400"> — {v.summary}</span>
                      {v.info_url && (
                        <a href={v.info_url} target="_blank" rel="noreferrer"
                           className="ml-1 text-indigo-400 hover:text-indigo-200">↗</a>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
          {lib.page_appearances.length > 0 && (
            <div>
              <button
                onClick={() => setLibOpen(p => ({ ...p, [lib.id]: { ...open, pages: !open.pages } }))}
                className="text-slate-400 hover:text-slate-200 text-xs"
              >
                Loaded on {lib.page_appearances.length} page{lib.page_appearances.length === 1 ? '' : 's'} {open.pages ? '▲' : '▼'}
              </button>
              {open.pages && (
                <ul className="mt-1 ml-3 text-xs space-y-0.5 text-slate-400">
                  {lib.page_appearances.map((p, i) => (
                    <li key={i} className="font-mono truncate">{p.url}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </li>
      )
    })}
  </ul>
)}
```

- [ ] **Step 4: Run tests — expect PASS**

Run from `frontend/`: `npm test -- AssetDetailDrawer`

Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/assets/AssetDetailDrawer.tsx frontend/src/components/assets/AssetDetailDrawer.test.tsx
git commit -m "frontend: drawer — Third-Party Libraries section with vulns + page appearances"
```

---

## Phase 8 — Integration test + browser QA

### Task 23: End-to-end integration test

**Files:**
- Create: `backend/tests/integration/test_web_libraries_e2e.py`

- [ ] **Step 1: Write the test**

Create `backend/tests/integration/test_web_libraries_e2e.py`:

```python
"""End-to-end: a fake HTML response runs through run_web_recon_async,
and we assert the web_libraries / web_library_vulnerabilities / page_appearances
tables get populated correctly. Requires MySQL + Redis (run via docker compose).
"""
import json
import pytest
import httpx
from datetime import datetime
from sqlalchemy import select
import redis.asyncio as aioredis

from app.config import get_settings
from app.models.asset import Asset, AssetType, AssetStatus, ScanJob, ScanJobType, ScanJobStatus
from app.models.web_library import WebLibrary, WebLibraryVulnerability, WebLibraryPageAppearance
from app.scanning.web_recon import run_web_recon_async
from app.scanning.retire_cache import store_retire_db

FAKE_HTML = """
<html><head>
  <script src="https://code.jquery.com/jquery-1.7.0.min.js"></script>
  <link rel="stylesheet" href="https://maxcdn.bootstrapcdn.com/bootstrap/5.0.0/css/bootstrap.min.css">
</head><body><a href="/page2">Page 2</a></body></html>
"""

FAKE_HTML_PAGE2 = "<html><body><script src=\"https://code.jquery.com/jquery-1.7.0.min.js\"></script></body></html>"


class FakeTransport(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request):
        if request.url.path == "/" or request.url.path == "":
            body = FAKE_HTML
        else:
            body = FAKE_HTML_PAGE2
        return httpx.Response(200, content=body.encode(), request=request,
                              headers={"content-type": "text/html"})


@pytest.mark.asyncio
async def test_e2e_jquery_vulnerable_bootstrap_clean(integration_db):
    # Seed Retire.js stub in Redis with the fallback data.
    client = aioredis.from_url(get_settings().redis_url, decode_responses=True)
    fallback = json.load(open("app/scanning/retire_js_fallback.json"))
    # Force the test to use a clean bootstrap version: trim bootstrap vulns to apply only below 3.4.0
    await store_retire_db(client, fallback)
    await client.aclose()

    # Seed an asset + scan job
    asset = Asset(name="example.com", url="https://example.com/",
                  type=AssetType.domain, status=AssetStatus.active)
    integration_db.add(asset)
    await integration_db.commit()
    await integration_db.refresh(asset)

    job = ScanJob(asset_id=asset.id, type=ScanJobType.web_recon, status=ScanJobStatus.pending)
    integration_db.add(job)
    await integration_db.commit()
    await integration_db.refresh(job)

    # Drive run_web_recon_async with our fake transport.
    # Monkeypatch Playwright out — run_web_recon_async calls fetch_with_playwright
    # unconditionally, but we don't need a real browser for matcher coverage.
    from app.scanning import web_recon as web_recon_mod
    monkeypatched = web_recon_mod.fetch_with_playwright
    async def _no_playwright(url, dest_path):
        return [], False
    web_recon_mod.fetch_with_playwright = _no_playwright
    try:
        async with httpx.AsyncClient(transport=FakeTransport()) as http:
            await run_web_recon_async(integration_db, http, asset_id=asset.id, scan_job_id=job.id)
    finally:
        web_recon_mod.fetch_with_playwright = monkeypatched

    # Assertions
    libs = (await integration_db.execute(select(WebLibrary).where(WebLibrary.asset_id == asset.id))).scalars().all()
    by_name = {l.library_name: l for l in libs}
    assert "jquery" in by_name
    assert "bootstrap" in by_name

    jq = by_name["jquery"]
    assert jq.version == "1.7.0"
    assert jq.is_vulnerable is True

    bs = by_name["bootstrap"]
    assert bs.version == "5.0.0"
    assert bs.is_vulnerable is False
    assert bs.severity_max is None

    appearances = (await integration_db.execute(
        select(WebLibraryPageAppearance).where(WebLibraryPageAppearance.web_library_id == jq.id)
    )).scalars().all()
    assert len(appearances) >= 1
```

Note: if there's no `integration_db` fixture in `backend/tests/integration/conftest.py`, fall back to the project's existing pattern (the recent risk-knowledge-graph plan introduced this; if you don't have one, replace `integration_db` with the `db` fixture and run against SQLite — the test still exercises the matcher + persistence end-to-end).

- [ ] **Step 2: Run the test**

Run: `docker compose exec backend pytest tests/integration/test_web_libraries_e2e.py -v`

The test monkey-patches `fetch_with_playwright` so it doesn't need a real browser. If TLS handshake also fails inside the container against the fake transport (it shouldn't — `fetch_tls_issuer` only fires for the asset's own hostname), monkey-patch it the same way: `web_recon_mod.fetch_tls_issuer = lambda url: None`.

Expected: 1 passed.

- [ ] **Step 3: Commit**

```bash
git add backend/tests/integration/test_web_libraries_e2e.py
git commit -m "test: e2e web libraries — jQuery 1.7 vulnerable, Bootstrap 5 clean"
```

---

### Task 24: Browser QA smoke + handoff doc

**Files:**
- Create: `docs/superpowers/HANDOFF-2026-05-20.md`

- [ ] **Step 1: Run the seed script and smoke the UI**

From the host (not the container — see CLAUDE.md "Known dev-env gotcha"):

```bash
cd backend && .venv/bin/python scripts/seed_browser_qa.py
# (use the printed session cookie)
cd ../frontend && npm run dev
```

In the browser:
1. Open `http://localhost:5173/assets`, click into an existing domain asset.
2. Trigger a scan via the "Scan now" button (or wait for the next polled scan to complete).
3. Reopen the drawer — confirm the "Third-Party Libraries" section appears with at least one entry once the scan finishes.
4. Open `http://localhost:5173/web-libraries` from the sidebar. Confirm the table renders and filters work (toggle "Vulnerable only", type a search term).

- [ ] **Step 2: Write the handoff**

Create `docs/superpowers/HANDOFF-2026-05-20.md` with sections:
- `## Where we are` — Web Libraries pillar complete (24/24 tasks).
- `## Verified` — backend unit + integration tests green, frontend tests green, browser smoke pass.
- `## Known limitations carried into next session` —
  - Dynamic scripts injected via GTM/Playwright always have `has_sri=False` (deliberate V1).
  - Vulnerabilities stored as snapshot per scan; not historical.
  - Library metadata YAML is ~30 entries; extend on demand as new libs surface.
- `## Possible follow-up pillars` — license detection, automated alerting on new CVE-affected libs, aggregate cross-asset advisories page, integration with the existing Intel Hub.

- [ ] **Step 3: Commit**

```bash
git add docs/superpowers/HANDOFF-2026-05-20.md
git commit -m "docs: handoff — web libraries pillar complete"
```

---

## Plan complete

24 tasks across 8 phases.

- **Phase 1 — Foundation** (Tasks 1–5): deps, models, migration, metadata YAML + loader.
- **Phase 2 — Retire.js cache** (Tasks 6–8): vendored fallback, Redis loader, daily refresh task.
- **Phase 3 — Parser/matcher/resolver** (Tasks 9–12): SRI map, URI/filename matcher, self-host/SRI flags, vuln resolver.
- **Phase 4 — Persistence** (Tasks 13–14): `_persist_page_result` returns id; full `persist_web_libraries`.
- **Phase 5 — Scanner integration** (Task 15): wire matcher + persistence into `run_web_recon_async`.
- **Phase 6 — API** (Tasks 16–18): schemas + per-asset endpoint + global router.
- **Phase 7 — Frontend** (Tasks 19–22): API client, new page, route/nav, drawer section.
- **Phase 8 — Integration + handoff** (Tasks 23–24): end-to-end test, browser QA, handoff doc.
