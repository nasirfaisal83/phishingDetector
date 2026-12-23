-- 002: the evidence-based "verified_safe" verdict and the sender-authentication status.
-- auth_status is a short code only (verified, failed, unaligned, none, unavailable, disabled).
-- No signature, key, domain or header content is stored.
ALTER TABLE scans DROP CONSTRAINT IF EXISTS scans_verdict_check;
ALTER TABLE scans ADD CONSTRAINT scans_verdict_check
    CHECK (verdict IN ('verified_safe', 'low_risk', 'suspicious', 'likely_phishing'));

ALTER TABLE scans ADD COLUMN IF NOT EXISTS auth_status text NOT NULL DEFAULT 'disabled'
    CHECK (auth_status IN ('verified', 'failed', 'unaligned', 'none', 'unavailable', 'disabled'));
