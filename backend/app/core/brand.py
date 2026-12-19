# app/core/brand.py
# The product name in one place. PRODUCT_NAME is shown to people (API title,
# TOTP issuer, messages), PRODUCT_SLUG is the lower-case form for technical
# names (logger names, lock names, file names, token prefixes).
#
# The product was called Pastegate before. Identifiers that existing data or
# deployments depend on keep the old name on purpose (crypto contexts, database
# name and roles, SIEM event fields, legacy token prefixes, the legacy org
# header and SSO group names); see the LEGACY_* names below and the comments
# at those places.

PRODUCT_NAME = 'Antipastar'
PRODUCT_SLUG = 'antipastar'

# Former name, only for reading old identifiers
LEGACY_SLUG = 'pastegate'
