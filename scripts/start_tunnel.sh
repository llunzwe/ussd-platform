#!/bin/bash
# USSD Platform Tunnel Script
# Exposes localhost:8000 to the internet for Africa's Talking webhooks

echo "=============================================="
echo "USSD PLATFORM - INTERNET TUNNEL"
echo "=============================================="
echo ""

# Check if server is running
if ! curl -s http://localhost:8000/health > /dev/null; then
    echo "❌ Server not running on localhost:8000"
    echo "   Start it first with:"
    echo "   cd packages/ledger-kernel && .venv/bin/uvicorn ussd_ledger.main:app --host 0.0.0.0 --port 8000"
    exit 1
fi

echo "✅ Server is running on localhost:8000"
echo ""

# Option 1: Try serveo.net (SSH-based, no signup required)
echo "Starting tunnel via serveo.net (free, no signup required)..."
echo ""
echo "⚠️  IMPORTANT: If this is your first time, you'll see a prompt about"
echo "   authenticity of host 'serveo.net'. Type 'yes' and press Enter."
echo ""

# Start SSH tunnel to serveo.net
# This exposes localhost:8000 as a public URL
ssh -R 80:localhost:8000 serveo.net 2>&1 | tee /tmp/tunnel.log &
SSH_PID=$!

echo "Tunnel process started (PID: $SSH_PID)"
echo "Waiting for tunnel to establish..."
sleep 10

# Extract the public URL from the log
PUBLIC_URL=$(grep -o 'https://[a-z0-9]*\.serveo\.net' /tmp/tunnel.log | head -1)

if [ -n "$PUBLIC_URL" ]; then
    echo ""
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║  🎉 TUNNEL ESTABLISHED!                                    ║"
    echo "╚════════════════════════════════════════════════════════════╝"
    echo ""
    echo "📢 PUBLIC URL: $PUBLIC_URL"
    echo ""
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║  AFRICA'S TALKING CALLBACK URLS (COPY-PASTE THESE)         ║"
    echo "╚════════════════════════════════════════════════════════════╝"
    echo ""
    echo "📱 USSD:"
    echo "   ${PUBLIC_URL}/v1/webhook/africastalking/ussd"
    echo ""
    echo "💬 SMS Incoming:"
    echo "   ${PUBLIC_URL}/v1/webhook/africastalking/sms/incoming"
    echo ""
    echo "📨 SMS Delivery:"
    echo "   ${PUBLIC_URL}/v1/webhook/africastalking/sms/delivery"
    echo ""
    echo "💚 WhatsApp:"
    echo "   ${PUBLIC_URL}/v1/webhook/africastalking/whatsapp"
    echo ""
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║  INSTRUCTIONS                                              ║"
    echo "╚════════════════════════════════════════════════════════════╝"
    echo ""
    echo "1. Go to https://account.africastalking.com"
    echo "2. USSD → Sandbox → Set Callback URL to the USSD URL above"
    echo "3. Add Header: X-Application-ID: demo-app-001"
    echo "4. Service Code: *384*14114#"
    echo ""
    echo "⚠️  Keep this terminal open to maintain the tunnel!"
    echo ""
    echo "Press Ctrl+C to stop the tunnel"
    
    # Wait for interrupt
    wait $SSH_PID
else
    echo ""
    echo "❌ Tunnel failed to establish"
    echo ""
    echo "Check the log: cat /tmp/tunnel.log"
    echo ""
    echo "Alternative options:"
    echo "1. Install ngrok: https://ngrok.com/download"
    echo "   Then run: ngrok http 8000"
    echo ""
    echo "2. Use localtunnel:"
    echo "   npm install -g localtunnel"
    echo "   lt --port 8000"
    echo ""
    echo "3. Deploy to a free cloud service like Render or Railway"
fi
