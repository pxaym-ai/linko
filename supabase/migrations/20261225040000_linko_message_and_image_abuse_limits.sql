-- LINKO message and image abuse controls.
-- Client-side controls are convenience only; all limits are enforced server-side.

-- Chat history deletion must go through the authenticated Edge Function so
-- associated private Storage objects are removed before message rows are deleted.
REVOKE DELETE ON TABLE public.messages FROM PUBLIC, anon, authenticated;
DROP POLICY IF EXISTS agent_delete_messages_in_assigned_conversations ON public.messages;

-- Fixed-window message rate limit: 30 messages per user per minute.
CREATE TABLE IF NOT EXISTS private.message_send_limits (
  user_id uuid PRIMARY KEY,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  window_started_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON TABLE private.message_send_limits FROM PUBLIC, anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION private.enforce_message_send_limit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_user_id uuid := auth.uid();
  v_attempts integer;
BEGIN
  IF v_user_id IS NULL OR NEW.sender_id IS DISTINCT FROM v_user_id THEN
    RAISE EXCEPTION 'LINKO_MESSAGE_SENDER_INVALID' USING ERRCODE = '42501';
  END IF;

  IF pg_catalog.char_length(pg_catalog.btrim(NEW.content)) = 0 THEN
    RAISE EXCEPTION 'LINKO_MESSAGE_EMPTY' USING ERRCODE = '22023';
  END IF;

  IF pg_catalog.char_length(NEW.content) > 4000 THEN
    RAISE EXCEPTION 'LINKO_MESSAGE_TOO_LONG' USING ERRCODE = '22001';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_user_id::text, 20261225)
  );

  INSERT INTO private.message_send_limits(user_id, attempts, window_started_at, updated_at)
  VALUES (v_user_id, 1, pg_catalog.now(), pg_catalog.now())
  ON CONFLICT (user_id) DO UPDATE
  SET attempts = CASE
        WHEN private.message_send_limits.window_started_at <= pg_catalog.now() - interval '1 minute' THEN 1
        ELSE private.message_send_limits.attempts + 1
      END,
      window_started_at = CASE
        WHEN private.message_send_limits.window_started_at <= pg_catalog.now() - interval '1 minute' THEN pg_catalog.now()
        ELSE private.message_send_limits.window_started_at
      END,
      updated_at = pg_catalog.now()
  RETURNING attempts INTO v_attempts;

  IF v_attempts > 30 THEN
    RAISE EXCEPTION 'LINKO_MESSAGE_RATE_LIMIT' USING ERRCODE = 'P0001';
  END IF;

  RETURN NEW;
END;
$function$;

REVOKE ALL ON FUNCTION private.enforce_message_send_limit() FROM PUBLIC, anon, authenticated;
DROP TRIGGER IF EXISTS linko_enforce_message_send_limit ON public.messages;
CREATE TRIGGER linko_enforce_message_send_limit
BEFORE INSERT ON public.messages
FOR EACH ROW
EXECUTE FUNCTION private.enforce_message_send_limit();

-- Storage upload policy: only conversation participants may upload, with a
-- serialized cap of 5 newly stored chat images per user in any rolling 5 minutes.
-- Existing objects are counted, so a rejected request does not need a separate
-- transaction to persist a failed-attempt counter.
CREATE TABLE IF NOT EXISTS private.image_upload_limits (
  user_id uuid PRIMARY KEY,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  window_started_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON TABLE private.image_upload_limits FROM PUBLIC, anon, authenticated, service_role;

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
  v_attempts integer;
BEGIN
  IF v_user_id IS NULL OR p_name IS NULL OR pg_catalog.strpos(p_name, '..') > 0 THEN
    RETURN false;
  END IF;

  v_conversation_text := pg_catalog.split_part(p_name, '/', 1);
  IF v_conversation_text !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}
REVOKE ALL ON FUNCTION private.can_upload_chat_image(text) FROM PUBLIC, anon;
GRANT USAGE ON SCHEMA private TO authenticated;
GRANT EXECUTE ON FUNCTION private.can_upload_chat_image(text) TO authenticated;

DROP POLICY IF EXISTS chat_images_upload ON storage.objects;
CREATE POLICY chat_images_upload
ON storage.objects
FOR INSERT
TO authenticated
WITH CHECK (
  bucket_id = 'chat-images'
  AND private.can_upload_chat_image(name)
);

     OR pg_catalog.array_length(storage.foldername(p_name), 1) <> 1 THEN
    RETURN false;
  END IF;
  v_conversation_id := v_conversation_text::uuid;

  IF NOT EXISTS (
    SELECT 1
    FROM public.conversations AS c
    WHERE c.id = v_conversation_id
      AND (c.user_id = v_user_id OR c.agent_id = v_user_id)
  ) THEN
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

DROP POLICY IF EXISTS chat_images_upload ON storage.objects;
CREATE POLICY chat_images_upload
ON storage.objects
FOR INSERT
TO authenticated
WITH CHECK (
  bucket_id = 'chat-images'
  AND private.can_upload_chat_image(name)
);
