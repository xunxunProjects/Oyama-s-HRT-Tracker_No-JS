/**
 * Styles for the server-rendered /nojs logbook.
 *
 * Served as a standalone stylesheet (no inline styles) so the page can run
 * under a CSP with `style-src 'self'` and no JavaScript at all.
 */
export const NOJS_CSS = `:root {
    color-scheme: light dark;
    --bg: #f5f7fa;
    --card: #ffffff;
    --text: #1c2430;
    --muted: #5a6778;
    --line: #d8e0ea;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --danger: #b42318;
    --danger-bg: #fef3f2;
    --danger-line: #fecdca;
    --warn-bg: #fffaeb;
    --warn-line: #fec84b;
    --warn-text: #7a4b00;
    --info-bg: #eff8ff;
    --info-line: #b2ddff;
    --info-text: #1849a9;
    --ok-bg: #ecfdf3;
    --ok-line: #abefc6;
    --ok-text: #067647;
    --code-bg: #eef2f7;
}

@media (prefers-color-scheme: dark) {
    :root {
        --bg: #10151c;
        --card: #18202a;
        --text: #e6edf5;
        --muted: #9fb0c3;
        --line: #2d3b4c;
        --accent: #6ea8fe;
        --accent-hover: #8bb9ff;
        --danger: #ff9c96;
        --danger-bg: #2b1718;
        --danger-line: #6b2b2b;
        --warn-bg: #2a2112;
        --warn-line: #7a5a15;
        --warn-text: #ffd786;
        --info-bg: #122036;
        --info-line: #1f4478;
        --info-text: #a9cbff;
        --ok-bg: #12251a;
        --ok-line: #245c39;
        --ok-text: #8be0ad;
        --code-bg: #111922;
    }
}

* {
    box-sizing: border-box;
}

html {
    -webkit-text-size-adjust: 100%;
}

body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", "Noto Sans SC", "Noto Sans TC", sans-serif;
    line-height: 1.55;
    font-size: 16px;
}

a {
    color: var(--accent);
}

a:hover {
    color: var(--accent-hover);
}

:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
}

.site-header {
    border-bottom: 1px solid var(--line);
    background: var(--card);
}

.header-inner {
    max-width: 1040px;
    margin: 0 auto;
    padding: 0.75rem 1rem;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem 1rem;
}

.brand {
    font-weight: 700;
    color: var(--text);
    text-decoration: none;
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    font-size: 1.05rem;
}

.brand:hover {
    color: var(--text);
}

.tag {
    font-size: 0.7rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 999px;
    padding: 0.1rem 0.45rem;
}

.site-nav {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.35rem 0.9rem;
    font-size: 0.92rem;
}

.site-nav a {
    text-decoration: none;
}

.site-nav a:hover {
    text-decoration: underline;
}

.who {
    color: var(--muted);
}

.inline-form {
    display: inline;
    margin: 0;
}

.link-button {
    background: none;
    border: 0;
    padding: 0;
    color: var(--accent);
    font: inherit;
    cursor: pointer;
    text-decoration: none;
}

.link-button:hover {
    text-decoration: underline;
    color: var(--accent-hover);
}

main {
    max-width: 1040px;
    margin: 0 auto;
    padding: 1.5rem 1rem 3rem;
}

h1 {
    font-size: 1.75rem;
    line-height: 1.25;
    margin: 0 0 0.6rem;
}

h2 {
    font-size: 1.15rem;
    margin: 0 0 0.5rem;
}

h3 {
    font-size: 1rem;
    margin: 1rem 0 0.35rem;
}

p {
    margin: 0.4rem 0;
}

ul {
    margin: 0.35rem 0;
    padding-left: 1.25rem;
}

li {
    margin: 0.2rem 0;
}

.muted {
    color: var(--muted);
    font-size: 0.9rem;
}

.eyebrow {
    text-transform: uppercase;
    letter-spacing: 0.06em;
    font-size: 0.75rem;
    font-weight: 700;
    color: var(--accent);
    margin: 0 0 0.35rem;
}

.hero {
    margin-bottom: 1.25rem;
}

.lede {
    font-size: 1.05rem;
    max-width: 46rem;
}

.actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.6rem;
    margin-top: 1rem;
}

.button {
    display: inline-block;
    border: 1px solid var(--line);
    background: var(--card);
    color: var(--text);
    padding: 0.5rem 0.95rem;
    border-radius: 8px;
    text-decoration: none;
    font: inherit;
    font-weight: 600;
    cursor: pointer;
    line-height: 1.3;
}

.button:hover {
    border-color: var(--accent);
    color: var(--text);
}

.button.primary {
    background: var(--accent);
    border-color: var(--accent);
    color: #ffffff;
}

.button.primary:hover {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
    color: #ffffff;
}

.button.danger {
    background: var(--danger);
    border-color: var(--danger);
    color: #ffffff;
}

.button.danger:hover {
    opacity: 0.9;
    color: #ffffff;
}

.button.small {
    padding: 0.3rem 0.6rem;
    font-size: 0.85rem;
}

.card {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 1rem 1.15rem;
    margin-bottom: 1rem;
}

.grid-3 {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 1rem;
    margin-bottom: 1rem;
}

.grid-3 .card {
    margin-bottom: 0;
}

@media (max-width: 780px) {
    .grid-3 {
        grid-template-columns: 1fr;
    }
}

.pill {
    display: inline-block;
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    border-radius: 999px;
    padding: 0.1rem 0.5rem;
    border: 1px solid var(--line);
    color: var(--muted);
    margin: 0 0 0.4rem;
}

.pill.warn {
    color: var(--warn-text);
    border-color: var(--warn-line);
    background: var(--warn-bg);
}

.pill.ok {
    color: var(--ok-text);
    border-color: var(--ok-line);
    background: var(--ok-bg);
}

.alert {
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 0.7rem 0.9rem;
    margin: 0.8rem 0;
}

.alert.error {
    background: var(--danger-bg);
    border-color: var(--danger-line);
    color: var(--danger);
}

.alert.warning {
    background: var(--warn-bg);
    border-color: var(--warn-line);
    color: var(--warn-text);
}

.alert.info {
    background: var(--info-bg);
    border-color: var(--info-line);
    color: var(--info-text);
}

.alert.success {
    background: var(--ok-bg);
    border-color: var(--ok-line);
    color: var(--ok-text);
}

.alert p {
    margin: 0.25rem 0;
}

.alert strong {
    display: block;
    margin-bottom: 0.15rem;
}

.form-narrow {
    max-width: 30rem;
}

.field {
    margin-bottom: 0.85rem;
}

.field label {
    display: block;
    font-weight: 600;
    margin-bottom: 0.25rem;
}

.field .hint {
    display: block;
    color: var(--muted);
    font-size: 0.83rem;
    margin-top: 0.2rem;
}

input[type="text"],
input[type="password"],
input[type="date"],
input[type="time"],
input[type="search"],
select,
textarea {
    width: 100%;
    font: inherit;
    color: var(--text);
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 0.45rem 0.55rem;
    min-height: 2.35rem;
}

textarea {
    resize: vertical;
    min-height: 4rem;
}

input[type="checkbox"] {
    width: 1.05rem;
    height: 1.05rem;
    vertical-align: -0.15rem;
    margin-right: 0.35rem;
}

.form-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0 0.75rem;
}

.form-grid .span-2 {
    grid-column: span 2;
}

.form-grid .span-4 {
    grid-column: 1 / -1;
}

@media (max-width: 760px) {
    .form-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .form-grid .span-4 {
        grid-column: 1 / -1;
    }
}

@media (max-width: 460px) {
    .form-grid {
        grid-template-columns: 1fr;
    }

    .form-grid .span-2,
    .form-grid .span-4 {
        grid-column: 1 / -1;
    }
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.92rem;
}

th,
td {
    text-align: left;
    padding: 0.45rem 0.5rem;
    border-bottom: 1px solid var(--line);
    vertical-align: top;
}

th {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--muted);
    white-space: nowrap;
}

td.nowrap {
    white-space: nowrap;
}

td.note-cell {
    max-width: 22rem;
    overflow-wrap: anywhere;
}

.row-actions {
    white-space: nowrap;
}

.empty {
    color: var(--muted);
    padding: 0.8rem 0;
}

.section-head {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 0.5rem;
    margin-bottom: 0.6rem;
}

.section-head h2 {
    margin: 0;
}

.danger-zone {
    border-color: var(--danger-line);
}

.danger-zone h2 {
    color: var(--danger);
}

.confirm-row {
    margin: 0.6rem 0;
}

code {
    background: var(--code-bg);
    border-radius: 4px;
    padding: 0.1rem 0.3rem;
    font-size: 0.9em;
}

.backup-codes {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr));
    gap: 0.5rem 0.75rem;
    margin: 0.75rem 0;
    padding-left: 1.5rem;
}

.backup-codes code {
    display: inline-block;
    letter-spacing: 0.03em;
    white-space: nowrap;
}

footer {
    border-top: 1px solid var(--line);
    color: var(--muted);
    font-size: 0.85rem;
    padding: 1rem;
    text-align: center;
}

footer p {
    max-width: 1040px;
    margin: 0.25rem auto;
}
`;
