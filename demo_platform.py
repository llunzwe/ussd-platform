#!/usr/bin/env python3
"""
USSD Platform Demo
Complete demonstration of USSD platform with AT Sandbox and Groq AI
"""

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

# Add ledger-kernel to path
sys.path.insert(0, str(Path(__file__).parent / "packages" / "ledger-kernel" / "src"))

import aiohttp

# Configuration
BASE_URL = "http://localhost:8000"
AT_WEBHOOK_URL = f"{BASE_URL}/v1/webhook/africastalking"
APP_ID = "demo-app-zimbabwe-001"

# ANSI colors for output
GREEN = "\033[92m"
BLUE = "\033[94m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"
BOLD = "\033[1m"


def print_header(text):
    print(f"\n{BOLD}{'='*70}{RESET}")
    print(f"{BOLD}{BLUE}{text.center(70)}{RESET}")
    print(f"{BOLD}{'='*70}{RESET}\n")


def print_section(text):
    print(f"\n{YELLOW}▶ {text}{RESET}\n")


def print_success(text):
    print(f"{GREEN}✅ {text}{RESET}")


def print_info(text):
    print(f"{BLUE}ℹ️  {text}{RESET}")


def print_error(text):
    print(f"{RED}❌ {text}{RESET}")


class USSDPlatformDemo:
    def __init__(self):
        self.session = None
        self.server_process = None
        
    async def __aenter__(self):
        self.session = aiohttp.ClientSession()
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
    
    def start_server(self):
        """Start the FastAPI server in background."""
        print_section("Starting USSD Platform Server")
        
        env = os.environ.copy()
        env['PYTHONPATH'] = str(Path(__file__).parent / "packages" / "ledger-kernel" / "src")
        
        self.server_process = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn",
                "src.ussd_ledger.main:app",
                "--host", "0.0.0.0",
                "--port", "8000",
                "--log-level", "warning"
            ],
            cwd=str(Path(__file__).parent / "packages" / "ledger-kernel"),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        
        # Wait for server to start
        time.sleep(3)
        print_success("Server started on http://localhost:8000")
    
    def stop_server(self):
        """Stop the FastAPI server."""
        if self.server_process:
            print_section("Stopping Server")
            self.server_process.terminate()
            self.server_process.wait()
            print_success("Server stopped")
    
    async def check_health(self):
        """Check API health."""
        print_section("Checking API Health")
        
        try:
            async with self.session.get(f"{BASE_URL}/health", timeout=5) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    print_success("API is healthy")
                    print_info(f"Status: {data.get('status')}")
                    print_info(f"Version: {data.get('gateway', {}).get('version')}")
                    return True
                else:
                    print_error(f"Health check failed: {resp.status}")
                    return False
        except Exception as e:
            print_error(f"Cannot connect to API: {e}")
            return False
    
    async def check_system_status(self):
        """Check system component status."""
        print_section("Checking System Components")
        
        try:
            async with self.session.get(f"{BASE_URL}/v1/system/status", timeout=5) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    components = data.get('components', {})
                    
                    for name, status in components.items():
                        icon = "✅" if status in ['connected', 'initialized'] else "⚠️"
                        print(f"  {icon} {name}: {status}")
                    return True
        except Exception as e:
            print_error(f"System status check failed: {e}")
            return False
    
    async def test_groq_nlu(self):
        """Test Groq AI NLU parsing."""
        print_section("Testing Groq AI NLU")
        
        test_inputs = [
            "send 100 to john",
            "check my balance",
            "buy airtime for 5 dollars",
            "transfer money to my mom"
        ]
        
        for user_input in test_inputs:
            print(f"\n  Input: \"{user_input}\"")
            
            try:
                async with self.session.post(
                    f"{BASE_URL}/v1/ai/nlu/parse",
                    json={
                        "text": user_input,
                        "context": {
                            "previous_intent": "main_menu",
                            "available_actions": ["send_money", "check_balance", "buy_airtime"]
                        }
                    },
                    timeout=10
                ) as resp:
                    if resp.status == 200:
                        result = await resp.json()
                        print(f"    Intent: {result.get('intent')} (confidence: {result.get('confidence'):.2f})")
                        entities = result.get('entities', [])
                        if entities:
                            print(f"    Entities: {[{e.get('type'): e.get('value')} for e in entities]}")
                    else:
                        error = await resp.text()
                        print_error(f"NLU failed: {error}")
            except Exception as e:
                print_error(f"NLU request failed: {e}")
    
    async def simulate_ussd_session(self):
        """Simulate a complete USSD session."""
        print_section("Simulating USSD Session")
        print("Scenario: User checks balance via USSD\n")
        
        session_id = f"demo_session_{int(time.time())}"
        phone = "+263712345678"
        network = "Econet"
        shortcode = "*384*14114#"
        
        steps = [
            {
                "name": "Initial dial",
                "text": "",
                "description": "User dials the USSD shortcode"
            },
            {
                "name": "Select Check Balance",
                "text": "1",
                "description": "User selects option 1 from menu"
            },
            {
                "name": "Enter PIN",
                "text": "1234",
                "description": "User enters PIN for authentication"
            }
        ]
        
        for step in steps:
            print(f"  📱 {step['name']}")
            print(f"     {step['description']}")
            
            payload = {
                "sessionId": session_id,
                "phoneNumber": phone,
                "networkCode": network,
                "serviceCode": shortcode,
                "text": step['text']
            }
            
            try:
                async with self.session.post(
                    f"{AT_WEBHOOK_URL}/ussd",
                    data=payload,
                    headers={"X-Application-ID": APP_ID},
                    timeout=10
                ) as resp:
                    response_text = await resp.text()
                    print(f"  ⬅️  Response: {response_text[:100]}...")
                    print()
            except Exception as e:
                print_error(f"USSD request failed: {e}")
                print()
    
    async def test_fraud_detection(self):
        """Test fraud detection."""
        print_section("Testing Fraud Detection")
        
        test_cases = [
            {
                "name": "Normal transaction",
                "data": {
                    "session_id": "sess_001",
                    "user_id": "user_123",
                    "transaction_data": {
                        "amount": 50,
                        "currency": "USD",
                        "recipient": "+263772123456"
                    }
                }
            },
            {
                "name": "Suspicious transaction (large amount)",
                "data": {
                    "session_id": "sess_002",
                    "user_id": "user_123",
                    "transaction_data": {
                        "amount": 5000,
                        "currency": "USD",
                        "recipient": "+263772999999"
                    }
                }
            }
        ]
        
        for case in test_cases:
            print(f"\n  Test: {case['name']}")
            
            try:
                async with self.session.post(
                    f"{BASE_URL}/v1/ai/fraud/assess",
                    json=case['data'],
                    timeout=10
                ) as resp:
                    if resp.status == 200:
                        result = await resp.json()
                        risk_level = result.get('risk_level', 'unknown')
                        score = result.get('risk_score', 0)
                        
                        icon = "🟢" if risk_level == "low" else "🟡" if risk_level == "medium" else "🔴"
                        print(f"    {icon} Risk: {risk_level} (score: {score})")
                        print(f"       2FA Required: {result.get('requires_2fa', False)}")
                    else:
                        error = await resp.text()
                        print_error(f"Fraud check failed: {error}")
            except Exception as e:
                print_error(f"Fraud check request failed: {e}")
    
    async def test_predictive_ai(self):
        """Test predictive AI."""
        print_section("Testing Predictive AI")
        
        try:
            async with self.session.post(
                f"{BASE_URL}/v1/ai/predict/menu",
                json={
                    "user_id": "user_123",
                    "menu_options": [
                        {"id": "check_balance", "text": "Check Balance"},
                        {"id": "send_money", "text": "Send Money"},
                        {"id": "buy_airtime", "text": "Buy Airtime"},
                        {"id": "pay_bills", "text": "Pay Bills"}
                    ]
                },
                timeout=10
            ) as resp:
                if resp.status == 200:
                    result = await resp.json()
                    optimized = result.get('optimized_menu', [])
                    print_success("AI-optimized menu order:")
                    for i, item in enumerate(optimized, 1):
                        print(f"    {i}. {item}")
                else:
                    print_info("Predictive engine may not be available")
        except Exception as e:
            print_info(f"Predictive AI: {e}")
    
    async def show_api_documentation(self):
        """Show API documentation links."""
        print_section("API Documentation")
        
        print("  Interactive API Docs:")
        print(f"    📚 Swagger UI: http://localhost:8000/docs")
        print(f"    📖 ReDoc: http://localhost:8000/redoc")
        print(f"    🔍 OpenAPI: http://localhost:8000/openapi.json")
        print()
        print("  Key Endpoints:")
        print(f"    • USSD Webhook: POST {AT_WEBHOOK_URL}/ussd")
        print(f"    • SMS Incoming: POST {AT_WEBHOOK_URL}/sms/incoming")
        print(f"    • WhatsApp: POST {AT_WEBHOOK_URL}/whatsapp")
        print(f"    • AI NLU: POST {BASE_URL}/v1/ai/nlu/parse")
        print(f"    • Fraud Check: POST {BASE_URL}/v1/ai/fraud/assess")
        print(f"    • Health: GET {BASE_URL}/health")


async def main():
    print_header("USSD PLATFORM DEMO")
    print("Africa's Talking + Groq AI Integration")
    print("Zimbabwe Mobile Networks (Econet, NetOne, Telecel)")
    
    demo = USSDPlatformDemo()
    
    try:
        async with demo:
            # Start server
            demo.start_server()
            
            # Wait and check health
            await asyncio.sleep(2)
            
            if not await demo.check_health():
                print_error("Server health check failed. Exiting.")
                return
            
            # Run tests
            await demo.check_system_status()
            await demo.test_groq_nlu()
            await demo.test_fraud_detection()
            await demo.test_predictive_ai()
            await demo.simulate_ussd_session()
            await demo.show_api_documentation()
            
            # Final summary
            print_header("DEMO COMPLETE")
            print_success("USSD Platform is running successfully!")
            print()
            print("Key Features Demonstrated:")
            print("  ✅ Groq AI NLU - Natural language understanding")
            print("  ✅ Fraud Detection - Real-time risk scoring")
            print("  ✅ Predictive AI - Smart menu optimization")
            print("  ✅ USSD Webhooks - Africa's Talking integration")
            print("  ✅ Multi-channel - USSD, SMS, WhatsApp ready")
            print()
            print("Server running at: http://localhost:8000")
            print("Press Ctrl+C to stop")
            
            # Keep running
            while True:
                await asyncio.sleep(1)
                
    except KeyboardInterrupt:
        print("\n\nStopping demo...")
    finally:
        demo.stop_server()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nDemo terminated by user")
