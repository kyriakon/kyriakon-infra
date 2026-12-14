# Kyriakon publishing — operator-approved design checkpoint

**Revision 11 · 14 December 2026 · Rounds 1–10, Q1–193.** Start with the [current prototype](../prototypes/kyriakon-publishing-prototype-v11.html). The [previous prototype](../prototypes/kyriakon-publishing-prototype-v10.html) preserves the interface through Q175 and the final Feed amendments.

Rounds 9 and 10 below supersede earlier presentation decisions where they differ, including filenames in Pages, check controls, Shop and Feed tabs, and placement of Publish all. The underlying publishing, permission and portability decisions carry forward. This is an offline demonstration with fictional data. Engineering and implementation acceptance remain open.

## Tracking and research

- Map #1228; shared prototype #1240; specialised Shop/Feed #1358, reviewed in the same conversation/prototype. Native interfaces #1350; docs #1355 (proposed docs.kyriakon.net, not deployed). Account management #1349; authentication #1353. Publication #1236; shared operations #1239; portable export #1241; layout #1238; file/media #1230/#1237.
- Shop #1309 closed, draft PR #1354 at 41ce6cb1; Feed #1310 closed, draft PR #1356 at f06a06e5. Read final resolution and operator amendments before older proposals. Neither PR merged or deployed at the time of review.
- Repository: https://github.com/kyriakon/kyriakon-infra . Public aesthetic: kyriakon/kyriakon-site DESIGN.md. Source of truth for the final schema and acceptance tests remains follow-on work.

## Shared publishing and public contract

- File-first. Ordinary Gemtext, portable source and static export. Versioned documented `config/site.toml`, path-keyed common page metadata with nested type-specific settings; preserve source/comments or refuse ambiguous structured changes. No private metadata, credentials or service internals in public files. Managed Gemtext publishes HTTPS plus native gemini. Ordinary pages/landing/feed retain original native source; Shop/Product generate standard Gemtext representations; Source label retained. Custom HTML only for homepage (separate original companion gemini file); independent hosting permits separate HTML and capsule sources.
- Browser, human SSH/gemini, SFTP, Git and MCP share operations/semantics and authority; no arbitrary shell, no agent SSH credentials, no OAuth. SFTP managed private drafts; Git main-only fast-forward push requires clean working tree; no hooks/builds. Isolated private previews, no active JS; no remote fetches for link checking or media. Bounded asset upload 16 MiB initial, local files/relative links, no automatic server conversion. Existing security/confinement, quotas and anti-resurrection gates remain.

## Rounds 1–2: navigation, files, editor (Q1–41)

- Website / Your website. Files, Appearance, History; Settings now centralised (round 6). Conditional Shop/Feed shortcuts; single editor or plural directory for multiple pages. Unpublished count visible across website workspace, review within Files. Pages (friendly titles with paths) and All files (real directory tree), collapsible IDE-style explorer with accessible ordinary directory fallback. Ordinary page label Page (technical `document` retained); Landing page, Shop, Feed; Product created in Shop. Custom HTML presented as homepage landing layout, no arbitrary page override. Nonstandard type shown next to status; Live, Draft, Unpublished changes, Pending deletion. Page title changes do not auto-rename. New page dedicated form, title-suggested editable address, displayed URL; navigation opt-in unchecked; ordinary files default, shops/feeds directory convention, override allowed.
- Edit, preview, download, rename/move, duplicate, revert to live version, delete draft/delete file. Multi-select download/move/delete with ordinary controls. Link updates during move checked by default, review affected changes before confirming, include relative links inside moved file and structured references; no silent redirects. Cancel editing for unsaved typing. Real paths retained, protected internals excluded.
- Native single textarea progressively enhanced with highlighting/line numbers; no second source display. Heading (level), List, Link, Quote, Code; local image/audio insertion; descriptive link text, local file picker or address, preview generated Gemtext and insert at cursor. Media upload in context, explicit replacement, optional local optimisation and metadata caveat, no new storage backend. Editor/Preview tabs; Website/gemini suboptions, preserve cursor/selection/undo when switching. Supported other text formats, structured and direct config editing; binary preview/download/replacement. No automatic source rewrites.
- Error blocks publication, not safe draft save; warning nonblocking; suggestion optional, explicit apply and undo. Gutter markers enabled by default, hideable; no coloured underline default. Expanded errors and separately expandable Warnings/Suggestions below; line navigation both ways; ignore preformatted contents for ordinary syntax suggestions. Delayed checks with JS, ordinary form check fallback. Warnings for ordinary missing local links, errors for required structured refs and unsafe invalid config. Contextual documentation links.

## Round 3: appearance (Q42–68; square swatches supersede octagons)

- Broadsheet system serif (`Iowan Old Style, Palatino, Georgia, Times New Roman, serif`), paper #faf7f2, ink #1c1a17, crimson #7b1e26, subtle rule #bdb3a8, 20px equivalent text, section numbering on. No compulsory logo, tagline, favicon or religious imagery. Website title/language; optional identity assets local. Tabs Identity, Typography & colours, Navigation, Footer, Advanced, Preview. System font dropdown (traditional serif, Georgia, Palatino, Times, system sans, Arial/Helvetica, Verdana, Trebuchet, monospace); small field-specific square palettes, native colour picker, hex entry; low contrast warning only. No hosted fonts. Additional typography through CSS. Reset visual preferences only, unsaved until save/publish.
- Ordered flat navigation, descriptive link text/address, local picker, external allowed, explicit up/down controls. Wrapped links default, optional native in-flow expandable Menu on mobile (no overlay/drawer default, no auto selection). Desktop same; no changes to gemini. Member footer text/ordered links independently configurable. Colophon below it; two default-on checkboxes: Show gemini and Source links; Show Kyriakon attribution. Fixed simple Kyriakon link, omitted from generated static exports; member-authored footer retained. Underlying individual source/gemini fields may remain separate.
- Stylesheet choice Broadsheet or Custom CSS only; expandable CSS input with Enable CSS (forced on for replacement), expandable JavaScript with Enable JavaScript off by default. Actual `www/theme/style.css` and `www/theme/script.js`, line-number shared editor, no duplicated config strings, preserve files/preferences on mode switches. Custom-only disables built-in appearance settings but retains values. JS never runs in ordinary private preview. Preview any page at desktop/mobile widths. Homepage layout in Page settings.

## Round 4: publication (Q69–88; supersedes #1236 whole-tree-only rule)

- Publish primary, Save draft secondary, explicit save/no autosave; warn before leaving unsaved changes. Publish current file/page directly when safe; unrelated drafts remain private. Publish all separate review/action. Explicit review of necessary dependent changes (images, index, structured metadata), never automatically include unrelated edits. Build full candidate from accepted revision + reviewed selection, validate and atomically activate. Preserve base/fingerprint binding, lease, quotas, accepted history and recovery. Semantic isolation of shared TOML required, not wholesale config file inclusion. Ambiguous/inseparable edits require review or refusal; exact algorithm/merge/rebase/crash contract open. No-op unchanged; known failure retains draft and previous live; uncertain state fail closed, no unsupported claims. Friendly review summary, expandable raw differences. Optional description, auto-generated from filenames if blank. Only errors block publication; warnings and suggestions do not require extra confirmation. Inline status messages; preserve conflicting unsaved text with compare/download, explicit reviewed replacement. Website-wide revert with explicit confirmation (does not affect live/history).
- Human editors can edit and publish as one permission, no separate Publisher role. Initially retained independent MCP grants, superseded by cumulative levels in round 6. Shared semantic permission enforcement remains required.

## Round 5: history (Q89–101)

- Accepted publications only, chronological newest first, description/date/source/changed-file count, privacy-conscious existing authorship where authorised (Git author not necessarily publisher), pagination. Per-version changed files/diffs, preview/download, expandable Git details; file-specific History tab. Restore file as draft, warn if replacing unpublished text, unrelated drafts remain. Whole-site restore requires clean tree, review, current validation/quota; creates new accepted commit, no reset/force push. With drafts refuse and offer review/export first. Never-published draft delete immediate; accepted file delete staged, Publish deletion; recursive folder delete reviewed count/references, protected roots excluded, no cascading external file deletion. Ordinary restoration part of editor authority.
- Purge history at bottom of History, manual human-only separate authority (round 6), clean tree, fresh action-bound authentication, typed PURGE, retains accepted content as fresh root commit. Separate activation and obsolete data cleanup status; no hidden recovery copy, no physical erasure/external cache/backup promise. Existing bounded backup retention and anti-resurrection gates mandatory.

## Round 6: central settings, connections, export (Q102–125)

- Central Settings separate from Website workspace: Account, Organisation (where applicable), Email, Website, Connections, Export. Personal details/security/recovery in Account; organisation-wide membership/renewal, storage, members, delegated permissions in Organisation; individual membership/storage in Account; presentation does not change underlying quota allocations. Delegate to eligible existing organisation accounts; Editor includes edit/publish/ordinary restore, additional human access management/purge authority separate. Personal SSH/gemini credentials and token management in Connections. Account architecture coordinated with #1349/#1353; no duplicate account settings or credential enrolment. Website settings show addresses and Unified publishing / Independent hosting, explicit reviewed clean-tree switch, preserve files, no conversion, validation and safe activation. Copyable actual native commands when #1350 finalised; no invented endpoints.
- Access token terminology. Three cumulative levels supersede prior independently selectable scopes: Read = published source, private drafts, history/download; Draft adds create/edit/upload/stage deletions, appearance and restore as drafts; Edit adds publish (selected/all) and restore/publish prior versions. No MCP purge, credential/admin/billing/mail authority; enabling JavaScript and mode switching manual only; Edit may maintain/publish already-enabled active HTML/JS. Draft cannot publish active code. Internal semantic enforcement against complete candidate diff (including config/active code/deletions) remains mandatory. One site per token, names, expiry 7/30/90(default)/Never with warning; exact trusted consent; provider disclosure warning, Edit warning; digest-only storage and one-time secret; immutable levels/expiry, create replacement then explicitly revoke; recheck revocation before activation, invalidate on transfer, no usage/activity tracking. No OAuth. No general batch MCP API. Protocol/transport/binary limits and real client tests retained. Human purge must not be callable via MCP at all.
- Two export choices: Website source ZIP including usable accepted Git repository and original files/config/assets (optional explicit private working tree as uncommitted files), or Published website and capsule ZIP containing public output including generated feeds and Gemtext; generated platform attribution omitted. Exclude secrets, internal metadata, hooks, purged objects; preserve authored content and required third-party notices. Native clone/fetch under Connections. Source snapshot consistent, bounded streaming, pinned accepted revision. Source archive includes old accepted content; disclose. On-demand storage breakdown, kernel quota authoritative, no analytics. The prior exclusion of a bundled Git archive is superseded.

## Round 7: Shop and Product (Q126–148)

- Shop defaults to Products; Editor contains introduction, Shop settings contains catalogue and ordering, Preview and History shared. Minimal new shop: name/address/currency/public order email (may be empty in draft), navigation opt-in. Minimal new product: name/address, then shared Editor (ordinary Gemtext description, title from first heading). Description and product settings are expandable in Editor, description initially open; collapsed section summaries. Save draft/Publish includes description and settings.
- Ordered local images, first cover, individual descriptions; remove association without deleting file, JS-free linked gallery. Price modes none/fixed/starting/free/custom, exact decimal strings in shop currency. Optional manual stock quantity, no automatic deductions or synchronisation; optional public exact count; zero suppresses ordering. Products with options use per-option quantities instead of conflicting aggregate counts. Available and listed independent, both default on; unlisted retains address. Unavailable, unlist and delete distinct.
- Ordered named purchase options, optional prices, checkout links and stock. Shop-wide ordering method Email / External checkout / both (email default), preferred method when both, per-product overrides; optional per-product email override. Central checkout-link editing across products edits the same metadata and saves drafts, no new database. Available checkout-only product/option without valid link blocks publication. No provider account integration.
- Public labels Order by email and Purchase; preferred ordering first. Visible email fallback where email ordering enabled. Editable shop-wide email subject/body with product and option placeholders, no automatic sending, omit default option line when not applicable. Product page and catalogue public HTML and generated standard Gemtext, grid default or list. No stock reservation/stock engine, cart or payment processing. Selective publication includes reviewed metadata and missing local dependencies only; unrelated products and settings remain drafts.
- Revision 9 implements synthetic shop and product interactions, basic grid/list and generated Gemtext previews, manual stock and selective publication. Published/static ZIP export of specialised pages, full semantic TOML separation, real image link galleries, real checkout/email handoff, exact validation, history metadata restoration and native parity remain implementation/verification work. Prototype uses ordinary in-memory metadata with no production code.

## Shop and Feed research boundaries

- Shop/Product: native provider-agnostic catalogue with ordinary Gemtext product documents and typed path-keyed settings. Email default (shop-wide checkout-only and both now also supported), explicit public email shop-level + overrides; prefilled editable subject/body templates with restricted placeholders/encoding, no auto-send. Optional reusable HTTPS checkout links; Stripe/SumUp guides, other affordable alternatives, no provider credentials, embeds, basket, payment processing, order backend, tracking, background provider fetches or platform subdomain delegation. Shop-level currency, exact decimal strings, optional/free/custom price, no FX or arithmetic, multiple labelled options and local photos, first cover, JS-free gallery, list/grid, unlisted separate from delete, unavailable suppresses ordering. Multiple catalogues, portable generated ordinary Gemtext, Source retained. Atomic validation and explicit reviewed dependencies. Provider verification and final schemas/copy remain.
- Feed: page type `feed`; original ordinary dated Gemtext index unchanged in native gemini; structured UI creates/selects/edits/unlinks local article links, explicit dates and portable permanent UUIDs; no Git timestamps as dates. Full-content RSS/Atom with linked media, bounded recent count (20 provisional), predictable URLs, independent intro and first-image preview settings. Multiple feeds; separate external newsletter subscription links with editor-only identity disclosure warning, no visitor warning mandate. No hosted subscriber database/list distribution/SMTP sending or dedicated feed CLI helper. Unlink preserves article and ID; restore stable date/ID. Mail reputation #1357 separate. Preserve unrelated prose, no source rewrites without approval. Feed-specific diagnostics and specialised UI/public copy agreed in Round 8 below.

## Remaining engineering/verification questions

- Exact documented schema, selective publication dependency graph and semantic config isolation, rebasing unrelated drafts safely, auth/revocation/candidate effects, crash recovery, quotas, export/anti-resurrection, cross-protocol parity and client interop, accessibility/no-JS forms, media and safe preview. Public docs hostname approval/deploy separate. No production code or live changes authorised.
- Revision 11 retains synthetic history, example credentials, simulated publication and sample account and quota views. The source ZIP reconstructs a local Git history. Earlier checks used git fsck, log and status on that archive. Real repository export, production renderers and permission enforcement remain engineering work. Keep #1240 and #1358 open pending integrated review and implementation acceptance.

## Round 8: Feed (Q149–175 plus final amendments)

- Feed is an ordinary dated Gemtext index; linked pages remain ordinary Page documents, not Article types. Pages, New page, Add existing page, Remove from feed, Delete file. Default Pages list with date first (ISO YYYY-MM-DD) and title alongside; clickable date opens a native date picker. Changes stage edits to the corresponding dated index link, not the linked file. Ordinary Editor/Preview/History for pages; contextual publication date above editor only when opened via a feed; both date controls edit same entry. No separate article metadata in page. Multiple feed associations permitted with distinct dates.
- Feed creation requires name/address, optional navigation. New page title/address/date, existing page association without moving or copying. Date defaults to current date, future date warning only, no scheduling. Editing a page does not change date or identity. Portable stable UUID for page identity in configuration, automatically maintained through rename/restore/export; no proprietary Gemtext syntax. Unlink retains page; deletion reviews affected links, never automatically deletes media.
- Feed settings: introductory paragraph default on, first local photograph default off, independent toggles; one chronological list, date descending with deterministic ties. RSS and Atom automatically generated full-content, linked media, bounded entry limits 10/20(default)/50/100 subject to tests. Native index preserved byte-for-byte as stored, no automatic rewriting/truncation. Subscription links grouped on/off; public Subscribe: RSS, Atom, gemini, optional Email. External Email subscription uses standard HTTPS link control analogous to external checkout, default disabled; editor-only provider identity disclosure warning; no embeds, credentials, subscriber storage, mail sending or visitor tracking. No configurable public link label.
- Exactly two publication scopes: Publish current page (including its ordinary deterministic feed associations when necessary) and Publish all repository-wide. No feed-wide publication action or automatic publishing of other linked drafts from the index editor. Publishing a page automatically updates its relevant dated links, IDs and generated subscription output atomically, without special confirmation or explanation for routine deterministic feed updates. Explicit review only for surprising/ambiguous dependencies; unrelated draft pages, feed entries, index prose and config must remain private. Ordinary feed index is still a page and may be published itself without publishing its unpublished targets; resolve missing targets first or Publish all. New feed prerequisites require safe dependency handling. Errors block invalid dates, declared missing targets, conflicting identifiers; warnings for future dates; suggestions for formatting, preserve ordinary non-entry prose/links.
- Revision 10 demonstrated existing live feed, creating a new linked page, publishing it without special confirmation while another page and link remained private, inline date changes and preview. JavaScript syntax check and Chromium 375px test passed after wrapping editing tabs (no overflow, no page errors). Prototype limitations: a new unpublished feed containing unpublished pages currently needs Publish all; production needs selective new-feed dependency review. Raw-index identifier reconciliation, specialised RSS/Atom XML generation, full metadata restore/delete/rename semantics and specialised static export are not complete. Real semantic merging, access/security and durability remain engineering work. No production changes.

## Round 9. Visual hierarchy and publishing workflows (Q176–182)

### Q176. Visual hierarchy

Keep the warm paper, dark ink, traditional serif and crimson active underline. Use 17–18 px body text in the workspace and 14–15 px for secondary information. Allow room between groups. Give the primary action a solid ink background, use underlined text for secondary actions and keep dividers sparse. Retain visible keyboard focus and accessible names.

### Q177. Editing a page

Give the document the largest share of the workspace. Keep a simple collapsible Pages explorer on desktop. On a phone, open the document with a clear route back to Pages. Remove the numbered workflow. Keep the page title prominent, with the path and publication state secondary. Group file management, page settings, help, display preferences and the optional publication description where they are needed. Preserve access to All files.

### Q178. Automatic checks

Check after a pause in typing and again at publication. A clean page shows no validation controls, counts or success message. Remove the manual check button and both display checkboxes from the enhanced editor. Enable highlighting and line markers by default. Retain access to display preferences outside the writing area and an ordinary form check when JavaScript is unavailable.

Expand blocking errors, link them to the affected lines and keep warnings and suggestions separately collapsible. Only errors prevent publication. Safe draft saves remain possible. Applying a suggestion requires a deliberate action and can be undone.

### Q179. Managing a shop

Open the shop on Products, with Introduction, Settings and History alongside it. Show the shop name, a visitor preview and a shop selector only when there are multiple shops. Leave the file explorer in Files. Use one prominent New product action and a secondary Add an existing page link.

Each product row has a linked name, a small cover photograph if present, price when supplied, availability and publication state. Distinguish unlisted products from unavailable products and private drafts. Omit writing help and file operations from the catalogue.

### Q180. Editing a product

Show photographs, price, availability, applicable stock, listing and the Gemtext description together. Keep options, ordering overrides and page settings tucked away until needed. Show ordering fields relevant to the effective method. Preserve shop defaults, per-option quantities and the common editor's formatting tools.

### Q181. Publication scope

Keep Publish and Save draft together for the current page. Show a site-wide unpublished changes link when changes exist. Put Publish all in that review only. In the catalogue, show shop publication controls only for changes to the shop itself. Publishing the shop leaves unrelated product drafts private.

### Q182. Visitor catalogue

Use a bookseller's layout with consistent image areas, serif names and prices beneath. Keep the grid free of card borders and badges. Use two or three columns where space permits, retain the list option and preserve native gemini output. Show availability where useful. Give the preferred ordering method visual priority while keeping the second method accessible when both are enabled. Suppress ordering for unavailable items.

## Round 10. Layout and interaction (Q183–193)

Approved on 14 December 2026, including the recommendation against quick actions in Q190.

- **Q183.** Use a two-line header with account navigation, workspace navigation and a conditional unpublished count. Keep publishing mode in Settings and omit routine success banners.
- **Q184.** Pages shows friendly names, specialised types and exceptional states. Mark the selection with a crimson rule. Show the path at the document. Reserve file paths, upload and folder creation for All files.
- **Q185.** On small screens use an in-flow Menu and a direct return to Pages, the originating shop or feed.
- **Q186.** Integrate named formatting actions with the editor. Offer three heading levels and image or audio insertion.
- **Q187.** Start with at least 480 px of writing space on desktop, expand with the document, and allow a smaller minimum on phones.
- **Q188.** Contain uncropped photos at a consistent size. Keep catalogue names aligned. Show additional product photos as linked thumbnails. Omit missing thumbnails and allow products without a photo.
- **Q189.** Group product name, price, options and ordering with the main image. Allow a longer Gemtext description below. Show readable action labels, a fallback email where applicable and no encoded order URLs in the website preview.
- **Q190.** Keep the catalogue free of quick-action menus. Members open the product to change its details.
- **Q191.** Feed mirrors Shop. Pages lists newest first with a readable date opening a date picker. Introduction retains the whole editable Gemtext index. Removing a link preserves its page.
- **Q192.** Show Appearance controls beside a live private preview on desktop. Retain a separate Preview view on small screens and keep member scripts inactive.
- **Q193.** Empty views use one short explanation and relevant actions. Offer existing pages only when eligible.

## Publishing terminology

### Publishing

A **draft** is a private version of a page or file. A draft can exist alongside an earlier live version.

**Unpublished changes** are the additions, edits and pending deletions that have yet to go live across a member's website.

### Shop

A **shop** is a page that presents a catalogue of products and sets shared ordering preferences.

A **product** is a page describing an item offered through a shop. A product can have its own photographs, price, options and ordering details.

The **catalogue** is the collection of products a shop presents to visitors.

The **introduction** is the member's text introducing a shop to its visitors.

**Listing** describes whether a product appears in the catalogue. An unlisted live product remains accessible at its address.

**Availability** describes whether a visitor can order a product or option. A listed product can be unavailable.

The **cover photograph** is the first photograph in a product's ordered set of photographs.

## Reviewing revision 11

Download the HTML and open it locally in a browser with JavaScript enabled. Reloading resets the tab. The default parish has a bookshop with three illustrated products and a feed with two notices. Append `?empty` to the file URL to try creating the first shop or feed.

1. In Files, type `=> missing.gmi Missing page` on a new line and follow its warning marker. Correct the path and check that the message disappears. Try `=> ../invalid.gmi Invalid path` on the home page. The error should allow Save draft and block Publish.
2. In Shop, open a product to edit its price. Save it as a draft and open View shop. Follow a product link and return to the catalogue. The private preview includes draft changes. Ordering actions are illustrative.
3. In Feed, choose a date, change it, then open the linked page. The date belongs to the feed entry. Introduction retains the full Gemtext index.
4. In Appearance, switch pages, colours and preview widths. This demonstration omits custom code, logos and favicons. On a narrow screen, use the Preview tab.

Chromium checks covered widths of 320, 375, 760, 768 and 1050 px. They exercised automatic diagnostics, suggestion undo, draft saving, blocking invalid publication, publishing a single product with an unrelated private draft, site-wide publication, empty states, multiple shops, photo upload, gallery links, ordering options, feed dates, feed publication, mobile navigation and the live Appearance preview. Physical devices, other browser engines and real services remain untested.
