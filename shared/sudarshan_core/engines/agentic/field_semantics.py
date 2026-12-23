"""
SUDARSHAN - Semantic Field Registry
Centralized keywords and disambiguation rules.
"""
from typing import Dict, List, Pattern
import re
from sudarshan_core.engines.agentic.field_taxonomy import FieldType

def _compile_fuzzy(keywords: List[str]) -> Pattern:
    safe_kws = []
    for kw in keywords:
        kw = kw.replace(" ", r"[\s\-_]*")
        safe_kws.append(f"\\b{kw}\\b")
    return re.compile("(" + "|".join(safe_kws) + ")", re.IGNORECASE)

class SemanticDefinition:
    def __init__(self, field_type: FieldType, keywords: List[str], input_types: List[str] = None):
        self.field_type = field_type
        self.keywords = keywords
        self.input_types = input_types or []
        self.pattern = _compile_fuzzy(keywords)

def _d(field_type: str, *keywords: str) -> SemanticDefinition:
    return SemanticDefinition(FieldType[field_type], list(keywords))


# FIRST MATCH WINS, so order is meaning: a specific caption must sit above the
# general word it contains ("Name of Mother" above "name", "Permanent Account
# Number" above "account number", "Login PIN" above "login").
#
# Keywords are matched against text already normalised by
# field_classifier.normalise_caption: lower case, apostrophes removed ("mothers
# name"), punctuation turned into spaces ("d o b", "mm yy").
SEMANTIC_REGISTRY = [
    _d("EMAIL_OTP", "email otp", "email code"),
    _d("PHONE", "phone", "phone number", "phone no", "mobile", "mobile number", "mobile no",
       "mob", "mob no", "contact number", "contact no", "telephone", "whats app", "cell number"),
    _d("EMAIL", "email", "e mail", "mail id", "mail address"),
    _d("PASSWORD", "login password", "password", "pass word", "passwd", "pwd"),
    _d("PASSCODE", "passcode", "pass code"),
    _d("SECURITY_ANSWER", "security answer", "security question answer", "security question",
       "secret answer"),

    # Payment rails before ADDRESS, which would otherwise claim "UPI address".
    _d("UPI_PIN", "upi pin", "upi passcode"),
    _d("UPI_ID", "upi id", "upi address", "upi", "vpa", "virtual payment address"),
    _d("MPIN", "mpin", "m pin", "mobile pin", "login mpin", "login pin"),
    _d("TPIN", "tpin", "t pin", "transaction pin"),
    _d("ATM_PIN", "atm pin", "atm card pin"),
    _d("CARD_PIN", "card pin", "debit pin", "credit card pin"),
    _d("PIN_CODE", "pin code", "postal pin", "area pin"),
    _d("POSTAL_CODE", "postal code", "post code", "area code"),
    _d("ZIP_CODE", "zip", "zip code"),
    _d("PIN", "pin"),
    _d("OTP", "otp", "one time password", "verification code", "verify code", "sms code",
       "security code", "auth code"),

    _d("CUSTOMER_ID", "customer id", "client id", "cust id"),
    _d("CUSTOMER_NUMBER", "customer number", "customer no", "crn"),
    _d("CIF", "cif", "cif number"),
    _d("USER_ID", "user id", "login id"),
    _d("USERNAME", "user name", "login", "login name"),

    # Attributes of a person, before the names that may qualify them
    # ("Father's occupation", "Relationship with nominee").
    _d("DATE_OF_BIRTH", "date of birth", "dob", "d o b", "birth date", "birthday"),
    _d("AGE", "age"),
    _d("GENDER", "gender", "sex"),
    _d("RELATIONSHIP", "relationship", "relation"),
    _d("OCCUPATION", "occupation", "profession", "designation", "employment type", "job title"),
    _d("INCOME", "annual income", "monthly income", "income", "salary", "turnover"),

    # Names of institutions and accounts.
    _d("BENEFICIARY_NAME", "beneficiary name", "payee name", "recipient name"),
    _d("ACCOUNT_HOLDER_NAME", "account holder", "account holder name", "account name",
       "name on account", "name as per bank"),
    _d("CARD_HOLDER_NAME", "card holder", "card holder name", "name on card"),
    _d("BRANCH_CODE", "branch code"),
    _d("BRANCH_NAME", "branch name", "branch"),
    _d("BANK_NAME", "bank name", "name of bank", "name of your bank"),
    _d("COMPANY_NAME", "company name", "company", "employer", "employer name", "organisation",
       "organization", "firm name"),

    # Names of people. A relative is a DIFFERENT person from the applicant, so
    # any mention of one outranks the bare word "name".
    _d("MOTHER_MAIDEN_NAME", "mother maiden name", "mothers maiden name", "maiden name"),
    _d("MOTHER_NAME", "mother", "mothers"),
    _d("FATHER_NAME", "father", "fathers", "parent name", "parents name"),
    _d("SPOUSE_NAME", "spouse", "spouses", "husband", "husbands", "wife", "wifes"),
    _d("GUARDIAN_NAME", "guardian", "guardians"),
    _d("NOMINEE_NAME", "nominee", "nominees"),
    _d("FIRST_NAME", "first name", "given name"),
    _d("LAST_NAME", "last name", "sur name", "family name"),
    _d("FULL_NAME", "name", "full name", "applicant"),

    # Address parts before ADDRESS's own generic word.
    _d("ADDRESS", "address", "full address", "street address"),
    _d("HOUSE_NUMBER", "house no", "house number", "house", "flat no", "flat number", "flat",
       "door no", "door number", "h no"),
    _d("STREET", "street", "road", "locality", "area"),
    _d("LANDMARK", "landmark"),
    _d("TALUKA", "taluka", "taluk"),
    _d("TEHSIL", "tehsil"),
    _d("DISTRICT", "district"),
    _d("CITY", "city", "town", "village"),
    _d("STATE", "state", "province"),
    _d("COUNTRY", "country", "nationality"),

    # "Permanent Account Number" is the PAN, not a bank account.
    _d("PAN", "pan", "pan number", "pan card", "permanent account number"),
    _d("AADHAAR", "aadhaar", "aadhar", "adhar", "adhaar", "uid", "uidai"),
    _d("PASSPORT", "passport"),
    _d("VOTER_ID", "voter id", "voter card", "epic"),
    _d("DRIVING_LICENSE", "driving license", "driving licence", "dl number", "dl no"),
    _d("VEHICLE_NUMBER", "vehicle", "vehicle number", "vehicle no", "registration plate"),

    _d("EMPLOYEE_ID", "employee id", "emp id"),
    _d("POLICY_NUMBER", "policy number", "policy no"),
    _d("REFERRAL_CODE", "referral code", "referral"),
    _d("PROMO_CODE", "promo code", "coupon code", "coupon"),
    _d("RECOVERY_CODE", "recovery code"),
    _d("TRANSACTION_ID", "transaction id", "txn id", "utr"),
    _d("REFERENCE_NUMBER", "reference number", "reference no", "challan", "consumer number",
       "consumer no", "bill number", "bill no", "application number", "application no"),
    _d("BENEFICIARY_ACCOUNT", "beneficiary account", "beneficiary account number", "payee account"),
    _d("ACCOUNT_NUMBER", "account number", "account no", "bank account", "acct", "a c", "ac no"),
    _d("IFSC", "ifsc", "ifsc code"),

    _d("CARD_EXPIRY", "expiry", "expiration", "valid thru", "valid till", "valid upto",
       "mm yy", "mm yyyy"),
    _d("CARD_CVV", "cvv", "cvc"),
    # A credit limit is what card-phishing forms ask for next to the number.
    _d("CREDIT_LIMIT", "credit limit", "available limit", "card limit", "total limit"),
    _d("CARD_NUMBER", "card number", "card no", "debit card", "credit card", "digits of card",
       "digits of your card", "digits of debit card", "card digits"),

    _d("AMOUNT", "amount", "payment amount", "transfer amount", "balance"),
    _d("DATE", "dd mm yyyy", "date"),
    _d("SEARCH_QUERY", "search", "query", "find", "look up"),
]

def resolve_contextual_ambiguity(candidate_type: FieldType, screen_type: str, input_type: str, max_length: int) -> FieldType:
    """Disambiguate overlapping words like PIN based on context."""
    st = (screen_type or "").upper()
    if candidate_type == FieldType.PIN:
        if st == "ADDRESS" or "ADDRESS" in st:
            return FieldType.PIN_CODE
        elif max_length == 6 and input_type in ["number", "text"] and st == "ADDRESS":
            return FieldType.PIN_CODE
        elif "numberPassword" in (input_type or "") or st in ["BANK_LOGIN", "PAYMENT", "TRANSFER", "LOGIN"]:
            if st == "UPI_PAYMENT":
                return FieldType.UPI_PIN
            return FieldType.MPIN
    return candidate_type
