#!/bin/bash

# Generate Claude Desktop config for x402 MCP server
# This script creates a config snippet with the correct absolute paths

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "════════════════════════════════════════════════════════════════"
echo "  X402 MCP Server - Claude Desktop Configuration"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "Add this to your Claude Desktop config file:"
echo ""
echo "macOS:     ~/Library/Application Support/Claude/claude_desktop_config.json"
echo "Windows:   %APPDATA%\\Claude\\claude_desktop_config.json"
echo "Linux:     ~/.config/Claude/claude_desktop_config.json"
echo ""
echo "════════════════════════════════════════════════════════════════"
echo ""

cat <<EOF
{
  "mcpServers": {
    "x402-payment": {
      "command": "node",
      "args": [
        "$PROJECT_DIR/dist/mcp-server.js"
      ],
      "env": {
        "FIREBLOCKS_API_KEY": "${FIREBLOCKS_API_KEY:-YOUR_API_KEY_HERE}",
        "FIREBLOCKS_VAULT_ACCOUNT_ID": "${FIREBLOCKS_VAULT_ACCOUNT_ID:-32}",
        "FIREBLOCKS_PRIVATE_KEY_PATH": "$PROJECT_DIR/.secrets/${FIREBLOCKS_KEY_FILENAME:-your-key.key}"
      }
    }
  }
}
EOF

echo ""
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "📝 Next steps:"
echo ""
echo "1. Copy the JSON above to your Claude Desktop config"
echo "2. Replace YOUR_API_KEY_HERE with your actual Fireblocks API key"
echo "3. Update the private key filename if different"
echo "4. Restart Claude Desktop"
echo ""
echo "💡 Tip: Load from .env file:"
echo "   source .env && ./scripts/generate-config.sh"
echo ""
echo "🧪 Test the server first:"
echo "   npx @modelcontextprotocol/inspector node dist/mcp-server.js"
echo ""
