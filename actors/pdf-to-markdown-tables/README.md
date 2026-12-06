# Fast PDF to Markdown & Table Extractor — Coordinate-Aware Layout, Tables & RAG Chunks

Deterministically convert batches of **PDF URLs** or **inline Base64 PDFs** into clean, structure-preserving **Markdown**, extracted **JSON & GitHub-Flavored Markdown tables**, **overlap-aware RAG chunks**, and **PDF metadata** — with zero headless browser overhead, zero anti-bot risk, and strict SSRF guardrails.

Built specifically for **AI / RAG Pipelines**, **n8n**, **Make**, **Dify**, **LangChain**, **LlamaIndex**, and **Model Context Protocol (MCP)** workflows with transparent **Pay-Per-Event (PPE)** billing.

---

## Why Use This Actor?

- **100% Deterministic & Ultra-Fast**: Pure Node.js coordinate-level extraction powered by `pdfjs-dist` — no slow OCR queues, no LLM hallucination drift, no browser memory bloat.
- **Coordinate-Aware Layout Reconstruction**: Extracts every text span with exact `(x, y, width, height, fontSize, fontName)` coordinates to reconstruct clean reading order (including 2-column academic papers), detect `#` / `##` / `###` headings via relative font-size clustering, strip repeated running headers & footers across pages, and fix hyphenated line-wraps (`transfor-\nmer` → `transformer`).
- **Dual-Format Table Extraction**: Detects aligned tabular grids via `(x, y)` column alignment clustering and emits **both** structured JSON tables (`{ page, headers, rows, records }`) and valid GitHub-Flavored Markdown tables (`| col1 | col2 |`).
- **RAG-Ready Overlap Chunking**: Splits extracted Markdown into configurable character-bounded chunks (`chunkSizeChars`, `chunkOverlapChars`) with exact `pageStart`, `pageEnd`, and `estimatedTokens` citations — drop directly into Pinecone, Qdrant, Weaviate, pgvector, or Dify Knowledge Bases.
- **Enterprise SSRF & Size Guardrails**: Blocks private, loopback, link-local, CGNAT, and cloud metadata IPs across initial URLs and every redirect hop, enforces `maxFileSizeMb` while streaming before buffering, and validates `%PDF-` magic headers immediately.
- **Private & Webhook-Friendly (`inlineBase64Pdfs`)**: Process private invoices, contracts, and internal reports directly from **n8n**, **Make**, or **Zapier** without exposing public URLs.

---

## Use Cases

1. **n8n / Dify / Make RAG Ingestion Pipelines**: Fetch research papers, product manuals, or financial PDFs and upsert overlap-aware chunks with page citations directly into a vector database.
2. **Structured Financial & Research Table Extraction**: Pull clean JSON rows and Markdown tables from earnings reports, NIST/W3C specs, and arXiv benchmarks without manual copy-paste.
3. **AI Agent Tooling (MCP / LangChain)**: Give Claude, Cursor, or autonomous agents a deterministic tool to read any PDF URL cleanly into token-counted Markdown.

---

## Input Example

```json
{
  "pdfUrls": [
    "https://arxiv.org/pdf/1706.03762.pdf"
  ],
  "inlineBase64Pdfs": [],
  "maxFileSizeMb": 25,
  "maxPages": 100,
  "extractTables": true,
  "chunkSizeChars": 1500,
  "chunkOverlapChars": 150,
  "includePageBreakdown": true,
  "concurrency": 4
}
```

### Private Workflow Example (n8n / Make Base64 Input)

```json
{
  "pdfUrls": [],
  "inlineBase64Pdfs": [
    {
      "filename": "q4-financial-summary.pdf",
      "base64": "JVBERi0xLjQK..."
    }
  ],
  "extractTables": true,
  "chunkSizeChars": 1200,
  "chunkOverlapChars": 120
}
```

---

## Output Example (Dataset Item)

```json
{
  "status": "ok",
  "sourceUrl": "https://arxiv.org/pdf/1706.03762.pdf",
  "filename": "1706.03762.pdf",
  "pageCount": 15,
  "processedPages": 15,
  "title": "Attention Is All You Need",
  "author": "Ashish Vaswani et al.",
  "creationDate": "2017-06-12T17:57:34.000Z",
  "markdown": "# Attention Is All You Need\n\n## 1 Introduction\n\n...",
  "plainText": "Attention Is All You Need\n\n1 Introduction\n\n...",
  "tables": [
    {
      "page": 8,
      "headers": ["Model", "EN-DE BLEU", "EN-FR BLEU"],
      "rows": [
        ["Transformer (base model)", "27.3", "38.1"],
        ["Transformer (big)", "28.4", "41.8"]
      ],
      "records": [
        { "Model": "Transformer (base model)", "EN-DE BLEU": "27.3", "EN-FR BLEU": "38.1" },
        { "Model": "Transformer (big)", "EN-DE BLEU": "28.4", "EN-FR BLEU": "41.8" }
      ],
      "markdown": "| Model | EN-DE BLEU | EN-FR BLEU |\n| --- | --- | --- |\n| Transformer (base model) | 27.3 | 38.1 |\n| Transformer (big) | 28.4 | 41.8 |"
    }
  ],
  "tableCount": 1,
  "chunks": [
    {
      "chunkIndex": 0,
      "pageStart": 1,
      "pageEnd": 1,
      "text": "# Attention Is All You Need\n\n...",
      "estimatedTokens": 362
    }
  ],
  "pages": [
    {
      "pageNumber": 1,
      "markdown": "# Attention Is All You Need...",
      "plainText": "Attention Is All You Need...",
      "tables": [],
      "wordCount": 420,
      "estimatedTokens": 680
    }
  ],
  "wordCount": 5920,
  "estimatedTokens": 9850,
  "extractedAt": "2026-12-06T14:30:00.000Z"
}
```

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `pdf-extracted` | Charged once per successfully converted PDF (failed, blocked, or invalid files are never charged) | `$0.0025` |

*Processing 100 PDFs costs just **$0.25 USD**.*

---

## MCP Integration (Claude Desktop / Cursor / Apify MCP Server)

Connect this Actor directly to Claude Desktop, Cursor, or any MCP-compatible AI workflow via Apify's hosted MCP server:

```json
{
  "mcpServers": {
    "apify-pdf-to-markdown": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?actors=<your-apify-username>/pdf-to-markdown-tables",
        "--header",
        "Authorization: Bearer ${APIFY_TOKEN}"
      ]
    }
  }
}
```

See [`mcp_tool_schema.json`](./mcp_tool_schema.json) for full MCP input and output schemas.
