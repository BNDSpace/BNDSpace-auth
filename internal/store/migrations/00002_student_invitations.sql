-- +goose Up
-- An invitation can hold one student record for its rightful owner.
ALTER TABLE invitations ADD COLUMN student_id text REFERENCES student_profiles;
ALTER TABLE invitations DROP CONSTRAINT invitations_check;
ALTER TABLE invitations ADD CONSTRAINT invitations_student CHECK (
    CASE WHEN identity='staff' THEN student_id IS NULL
         WHEN student_id IS NULL THEN privilege='dev' AND inviter IS NULL
         ELSE privilege='user' AND inviter IS NOT NULL END);
CREATE INDEX invitations_student_id ON invitations(student_id) WHERE student_id IS NOT NULL;

-- +goose Down
DELETE FROM invitations WHERE student_id IS NOT NULL;
ALTER TABLE invitations DROP CONSTRAINT invitations_student;
DROP INDEX invitations_student_id;
ALTER TABLE invitations DROP COLUMN student_id;
ALTER TABLE invitations ADD CONSTRAINT invitations_check CHECK (identity='staff' OR (privilege='dev' AND inviter IS NULL));
