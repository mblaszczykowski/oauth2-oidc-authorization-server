-- authorization_codes.scope was the only TEXT (space-delimited) scope column in the schema;
-- clients.allowed_scopes, refresh_tokens.scope and consents.scope are all TEXT[]. Same logical
-- Set<String> in every case, two unrelated storage/serialization strategies side by side for
-- no reason. Standardize on TEXT[] to match the other three tables.

ALTER TABLE authorization_codes ADD COLUMN scope_array TEXT[];
UPDATE authorization_codes SET scope_array = string_to_array(scope, ' ');
ALTER TABLE authorization_codes ALTER COLUMN scope_array SET NOT NULL;
ALTER TABLE authorization_codes DROP COLUMN scope;
ALTER TABLE authorization_codes RENAME COLUMN scope_array TO scope;
