-- Serialize chat deletion against message inserts and image uploads.
-- The deletion lease blocks new writes while the Edge Function drains messages and Storage objects.

ALTER TABLE public.conversations
  ADD COLUMN IF NOT EXISTS deleting_at timestamptz;

CREATE OR REPLACE FUNCTION private.guard_message_insert_during_chat_deletion()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_deleting_at timestamptz;
BEGIN
  SELECT c.deleting_at
    INTO v_deleting_at
  FROM public.conversations AS c
  WHERE c.id = NEW.conversation_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'LINKO_CONVERSATION_NOT_FOUND' USING ERRCODE = '23503';
  END IF;

  IF v_deleting_at IS NOT NULL THEN
    RAISE EXCEPTION 'LINKO_CHAT_DELETION_IN_PROGRESS' USING ERRCODE = 'P0001';
  END IF;

  RETURN NEW;
END;
$function$;

REVOKE ALL ON FUNCTION private.guard_message_insert_during_chat_deletion() FROM PUBLIC, anon, authenticated;
DROP TRIGGER IF EXISTS linko_guard_message_insert_during_chat_deletion ON public.messages;
CREATE TRIGGER linko_guard_message_insert_during_chat_deletion
BEFORE INSERT ON public.messages
FOR EACH ROW
EXECUTE FUNCTION private.guard_message_insert_during_chat_deletion();

CREATE OR REPLACE FUNCTION private.can_upload_chat_image(p_name text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_user_id uuid := auth.uid();
  v_conversation_text text;
  v_conversation_id uuid;
  v_deleting_at timestamptz;
  v_attempts integer;
BEGIN
  IF v_user_id IS NULL OR p_name IS NULL OR pg_catalog.strpos(p_name, '..') > 0 THEN
    RETURN false;
  END IF;

  v_conversation_text := pg_catalog.split_part(p_name, '/', 1);
  IF v_conversation_text !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR COALESCE(pg_catalog.array_length(storage.foldername(p_name), 1), 0) <> 1 THEN
    RETURN false;
  END IF;
  v_conversation_id := v_conversation_text::uuid;

  SELECT c.deleting_at
    INTO v_deleting_at
  FROM public.conversations AS c
  WHERE c.id = v_conversation_id
    AND (
      c.user_id = v_user_id
      OR (
        c.agent_id = v_user_id
        AND EXISTS (
          SELECT 1
          FROM public.organization_members AS m
          WHERE m.organization_id = c.organization_id
            AND m.user_id = v_user_id
            AND m.role = 'agent'
            AND m.status = 'active'
        )
      )
    )
  FOR SHARE OF c;

  IF NOT FOUND OR v_deleting_at IS NOT NULL THEN
    RETURN false;
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_user_id::text, 20261226)
  );

  INSERT INTO private.image_upload_limits(user_id, attempts, window_started_at, updated_at)
  VALUES (v_user_id, 1, pg_catalog.now(), pg_catalog.now())
  ON CONFLICT (user_id) DO UPDATE
  SET attempts = CASE
        WHEN private.image_upload_limits.window_started_at <= pg_catalog.now() - interval '5 minutes' THEN 1
        ELSE private.image_upload_limits.attempts + 1
      END,
      window_started_at = CASE
        WHEN private.image_upload_limits.window_started_at <= pg_catalog.now() - interval '5 minutes' THEN pg_catalog.now()
        ELSE private.image_upload_limits.window_started_at
      END,
      updated_at = pg_catalog.now()
  RETURNING attempts INTO v_attempts;

  RETURN v_attempts <= 5;
END;
$function$;

REVOKE ALL ON FUNCTION private.can_upload_chat_image(text) FROM PUBLIC, anon;
GRANT USAGE ON SCHEMA private TO authenticated;
GRANT EXECUTE ON FUNCTION private.can_upload_chat_image(text) TO authenticated;
