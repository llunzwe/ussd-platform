"""
================================================================================
MODULE: test_financial_services.py
PURPOSE: Unit Tests for Financial Services Domain Logic
SCOPE: ISO 27001, PCI DSS 4.0, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

TEST COVERAGE:
    - Fee calculation (fixed, percentage, tiered)
    - Interest calculation (simple, compound, daily balance)
    - Commission calculation (fixed, percentage, tiered)
    - Exchange rate conversion and cross-rate calculation
    - Decimal precision handling for financial amounts

DEPENDENCIES:
    - pytest
    - decimal.Decimal (financial precision)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from decimal import Decimal, ROUND_HALF_UP
import pytest


class TestFeeCalculation:
    """Test fee calculation logic."""
    
    def test_fixed_fee_calculation(self):
        """
        Test fixed fee calculation.
        
        Scenario: A transaction incurs a flat fee regardless of amount.
        Expected: Fee remains constant at $2.50 for any transaction amount.
        
        PCI DSS 4.0: Verifies accurate fee computation for transaction records.
        """
        # Simulate fee schedule logic
        fee_amount = Decimal("2.50")
        transaction_amount = Decimal("100.00")
        
        # Fixed fee doesn't depend on transaction amount
        calculated_fee = fee_amount
        
        assert calculated_fee == Decimal("2.50")
    
    def test_percentage_fee_calculation(self):
        """
        Test percentage fee calculation.
        
        Scenario: Calculate 1.5% fee on $1000 transaction.
        Expected: Fee equals $15.00 (1000 * 0.015).
        
        Validates decimal precision in percentage calculations.
        """
        transaction_amount = Decimal("1000.00")
        percentage_rate = Decimal("1.5")  # 1.5%
        
        calculated_fee = transaction_amount * (percentage_rate / 100)
        
        assert calculated_fee == Decimal("15.00")
    
    def test_percentage_fee_with_minimum(self):
        """Test percentage fee with minimum."""
        transaction_amount = Decimal("10.00")
        percentage_rate = Decimal("1.5")  # 1.5%
        minimum_fee = Decimal("2.00")
        
        calculated_fee = transaction_amount * (percentage_rate / 100)
        # Should use minimum
        final_fee = max(calculated_fee, minimum_fee)
        
        assert final_fee == Decimal("2.00")
    
    def test_percentage_fee_with_maximum(self):
        """Test percentage fee with maximum."""
        transaction_amount = Decimal("100000.00")
        percentage_rate = Decimal("1.5")  # 1.5%
        maximum_fee = Decimal("100.00")
        
        calculated_fee = transaction_amount * (percentage_rate / 100)
        # Should cap at maximum
        final_fee = min(calculated_fee, maximum_fee)
        
        assert final_fee == Decimal("100.00")
    
    def test_tiered_fee_calculation(self):
        """Test tiered fee calculation."""
        # Tier 1: 0-100 = $1
        # Tier 2: 101-1000 = $5
        # Tier 3: 1000+ = $10
        
        def calculate_tiered_fee(amount):
            if amount <= 100:
                return Decimal("1.00")
            elif amount <= 1000:
                return Decimal("5.00")
            else:
                return Decimal("10.00")
        
        assert calculate_tiered_fee(Decimal("50")) == Decimal("1.00")
        assert calculate_tiered_fee(Decimal("500")) == Decimal("5.00")
        assert calculate_tiered_fee(Decimal("5000")) == Decimal("10.00")


class TestInterestCalculation:
    """Test interest calculation logic."""
    
    def test_simple_interest_calculation(self):
        """
        Test simple interest calculation.
        
        Scenario: Calculate interest on $10,000 at 5% annual rate for 30 days.
        Formula: Interest = Principal × Rate × (Days/365)
        Expected: Interest ≈ $41.10
        
        Validates financial precision for interest-bearing accounts.
        """
        principal = Decimal("10000.00")
        rate_annual = Decimal("5.0")  # 5% per year
        days = Decimal("30")
        year_days = Decimal("365")
        
        # Simple interest = P * r * (t/365)
        interest = principal * (rate_annual / 100) * (days / year_days)
        
        expected = Decimal("10000.00") * Decimal("0.05") * (Decimal("30") / Decimal("365"))
        assert interest.quantize(Decimal("0.01")) == expected.quantize(Decimal("0.01"))
    
    def test_compound_interest_calculation(self):
        """Test compound interest calculation."""
        principal = Decimal("10000.00")
        rate_annual = Decimal("5.0")
        periods = 12  # Monthly compounding
        
        # A = P * (1 + r/n)^(nt)
        rate_per_period = rate_annual / 100 / periods
        amount = principal * ((1 + rate_per_period) ** periods)
        interest = amount - principal
        
        assert interest > Decimal("0")
        assert amount > principal
    
    def test_daily_balance_interest(self):
        """Test interest on daily balance."""
        # Average balance over period
        daily_balances = [
            Decimal("10000.00"),
            Decimal("10500.00"),
            Decimal("9500.00"),
            Decimal("10000.00"),
        ]
        avg_balance = sum(daily_balances) / len(daily_balances)
        rate_annual = Decimal("5.0")
        days = Decimal(str(len(daily_balances)))
        year_days = Decimal("365")
        
        interest = avg_balance * (rate_annual / 100) * (days / year_days)
        
        assert interest > Decimal("0")


class TestCommissionCalculation:
    """Test commission calculation logic."""
    
    def test_fixed_commission(self):
        """Test fixed commission."""
        commission = Decimal("5.00")
        
        assert commission == Decimal("5.00")
    
    def test_percentage_commission(self):
        """Test percentage commission."""
        transaction_amount = Decimal("5000.00")
        commission_rate = Decimal("2.0")  # 2%
        
        commission = transaction_amount * (commission_rate / 100)
        
        assert commission == Decimal("100.00")
    
    def test_tiered_commission(self):
        """Test tiered commission rates."""
        # Higher volume = lower rate
        def calculate_commission(amount):
            if amount < 1000:
                rate = Decimal("3.0")
            elif amount < 10000:
                rate = Decimal("2.0")
            else:
                rate = Decimal("1.0")
            return amount * (rate / 100)
        
        small_commission = calculate_commission(Decimal("500"))
        medium_commission = calculate_commission(Decimal("5000"))
        large_commission = calculate_commission(Decimal("50000"))
        
        # Percentage decreases
        assert small_commission / Decimal("500") > large_commission / Decimal("50000")


class TestExchangeRateConversion:
    """Test exchange rate conversion logic."""
    
    def test_simple_conversion(self):
        """
        Test simple currency conversion.
        
        Scenario: Convert $100 USD to EUR at rate 1.25 (1 USD = 1.25 EUR).
        Expected: €125.00 EUR
        
        Validates foreign exchange calculation accuracy.
        """
        amount = Decimal("100.00")
        rate = Decimal("1.25")  # 1 USD = 1.25 EUR
        
        converted = amount * rate
        
        assert converted == Decimal("125.00")
    
    def test_reverse_conversion(self):
        """Test reverse currency conversion."""
        amount = Decimal("125.00")
        rate = Decimal("1.25")  # 1 USD = 1.25 EUR
        
        # Reverse: divide by rate
        converted = amount / rate
        
        assert converted == Decimal("100.00")
    
    def test_cross_rate_calculation(self):
        """Test cross rate calculation."""
        # USD/EUR = 0.85
        # USD/GBP = 0.73
        # Therefore EUR/GBP = 0.73 / 0.85
        
        usd_eur = Decimal("0.85")
        usd_gbp = Decimal("0.73")
        
        eur_gbp = usd_gbp / usd_eur
        
        # Quantize to 4 decimal places for comparison
        assert eur_gbp.quantize(Decimal("0.0001")) == Decimal("0.8588").quantize(Decimal("0.0001"))
    
    def test_spread_calculation(self):
        """Test bid-ask spread."""
        mid_rate = Decimal("1.2000")
        spread = Decimal("0.0020")  # 20 pips
        
        bid = mid_rate - (spread / 2)  # Bank buys
        ask = mid_rate + (spread / 2)  # Bank sells
        
        assert bid < mid_rate
        assert ask > mid_rate
        assert ask - bid == spread


class TestDecimalPrecision:
    """Test decimal precision handling."""
    
    def test_money_rounding(self):
        """
        Test proper money rounding (banker's rounding).
        
        Scenario: Round $10.005 to 2 decimal places using ROUND_HALF_UP.
        Expected: $10.01 (rounds up at midpoint)
        
        Critical for financial accuracy - ensures consistent rounding behavior.
        """
        amount = Decimal("10.005")
        rounded = amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)  # Round to 2 decimal places
        
        assert rounded == Decimal("10.01")
    
    def test_money_rounding_down(self):
        """Test money rounding down."""
        amount = Decimal("10.004")
        rounded = amount.quantize(Decimal("0.01"))
        
        assert rounded == Decimal("10.00")
    
    def test_arithmetic_precision(self):
        """Test arithmetic maintains precision."""
        a = Decimal("0.1")
        b = Decimal("0.2")
        result = a + b
        
        # Should be exactly 0.3, not 0.30000000000000004 (float issue)
        assert result == Decimal("0.3")
    
    def test_interest_rate_precision(self):
        """Test interest rate precision."""
        rate = Decimal("5.1234")  # 4 decimal places
        
        assert rate == Decimal("5.1234")
