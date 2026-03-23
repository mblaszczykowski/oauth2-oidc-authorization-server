# Diagrams

Sources are plain Mermaid (`src/*.mmd`), rendered to SVG with
[`@mermaid-js/mermaid-cli`](https://github.com/mermaid-js/mermaid-cli). Each one gets rendered
twice: once with the `default` theme on a white background, once with the `dark` theme on GitHub's
dark background (`#0d1117`). The README picks whichever matches the viewer's theme through an HTML
`<picture>`/`prefers-color-scheme` switch.

## Regenerating

No install needed, `npx` fetches `mermaid-cli` on first run:

```bash
cd docs/diagrams
for f in src/*.mmd; do
  name=$(basename "$f" .mmd)
  npx -y @mermaid-js/mermaid-cli -i "$f" -o "${name}-light.svg" -t default -b white -w 1000
  npx -y @mermaid-js/mermaid-cli -i "$f" -o "${name}-dark.svg"  -t dark    -b "#0d1117" -w 1000
done
```

Regenerate after editing a `.mmd` source and commit the resulting SVGs. The README embeds the
rendered files directly, not the Mermaid source, so nothing needs to render at view time.

## Files

| Source | What it shows |
|---|---|
| `architecture.mmd` | System context: browsers, the two SPAs, the server, Postgres/Valkey, metrics |
| `module-graph.mmd` | Maven module dependency graph (hexagonal architecture) |
| `authorization-code-pkce.mmd` | The core flow: `/authorize` → `/login` → `/consent` → `/token` → `/userinfo` |
| `refresh-token-rotation.mmd` | Rotation on every use, and what happens when a rotated token gets replayed |
| `dpop.mmd` | Sender-constrained access tokens (RFC 9449) |
| `device-authorization-grant.mmd` | The browserless flow (RFC 8628) |
