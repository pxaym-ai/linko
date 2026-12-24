-- Invite-code brute-force protection and missing FK indexes.
-- Failed guesses are counted per anonymous/authenticated user UUID. Supabase Auth's
-- anonymous sign-in endpoint additionally enforces its platform IP-based limit.

CREATE SCHEMA IF NOT EXISTS private;
REVOKE ALL ON SCHEMA private FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA private TO service_role;

CREATE TABLE IF NOT EXISTS private.invite_attempt_limits (
  user_id uuid PRIMARY KEY,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  window_started_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON TABLE private.invite_attempt_limits FROM PUBLIC, anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION private.is_invite_rate_limited(p_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM private.invite_attempt_limits AS l
    WHERE l.user_id = p_user_id
      AND l.attempts >= 10
      AND l.window_started_at > now() - interval '10 minutes'
  );
$function$;

CREATE OR REPLACE FUNCTION private.record_invite_failure(p_user_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  INSERT INTO private.invite_attempt_limits(user_id, attempts, window_started_at, updated_at)
  VALUES (p_user_id, 1, now(), now())
  ON CONFLICT (user_id) DO UPDATE
  SET attempts = CASE
        WHEN private.invite_attempt_limits.window_started_at <= now() - interval '10 minutes' THEN 1
        ELSE private.invite_attempt_limits.attempts + 1
      END,
      window_started_at = CASE
        WHEN private.invite_attempt_limits.window_started_at <= now() - interval '10 minutes' THEN now()
        ELSE private.invite_attempt_limits.window_started_at
      END,
      updated_at = now();
END;
$function$;

REVOKE ALL ON FUNCTION private.is_invite_rate_limited(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.record_invite_failure(uuid) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.verify_invite_code(p_code text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_valid boolean;
  v_user_id uuid := auth.uid();
BEGIN
  IF v_user_id IS NULL THEN RETURN false; END IF;
  IF private.is_invite_rate_limited(v_user_id) THEN
    RAISE EXCEPTION '请求过于频繁，请 10 分钟后重试';
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM public.organizations
    WHERE upper(code) = upper(trim(coalesce(p_code, '')))
  ) INTO v_valid;

  IF NOT v_valid THEN PERFORM private.record_invite_failure(v_user_id); END IF;
  RETURN v_valid;
END;
$function$;

CREATE OR REPLACE FUNCTION public.get_ace888_agents(p_code text)
RETURNS TABLE(agent_id uuid, nickname text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_user_id uuid := auth.uid();
  v_valid boolean;
BEGIN
  IF v_user_id IS NULL THEN RAISE EXCEPTION '请先登录'; END IF;
  IF private.is_invite_rate_limited(v_user_id) THEN
    RAISE EXCEPTION '请求过于频繁，请 10 分钟后重试';
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM public.organizations
    WHERE code = upper(trim(coalesce(p_code, '')))
  ) INTO v_valid;

  IF NOT v_valid THEN
    PERFORM private.record_invite_failure(v_user_id);
    RETURN;
  END IF;

  RETURN QUERY
  SELECT m.user_id, coalesce(nullif(trim(p.nickname), ''), '客服')
  FROM public.organizations AS o
  JOIN public.organization_members AS m ON m.organization_id = o.id
  LEFT JOIN public.profiles AS p ON p.id = m.user_id
  WHERE o.code = upper(trim(p_code))
    AND m.role = 'agent'
    AND m.status = 'active';
END;
$function$;

CREATE OR REPLACE FUNCTION public.start_guest_conversation(p_code text, p_agent_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_org_id uuid;
  v_conversation_id uuid;
  v_user_id uuid := auth.uid();
BEGIN
  IF v_user_id IS NULL THEN RAISE EXCEPTION '请先登录'; END IF;
  IF private.is_invite_rate_limited(v_user_id) THEN
    RAISE EXCEPTION '请求过于频繁，请 10 分钟后重试';
  END IF;

  SELECT id INTO v_org_id
  FROM public.organizations
  WHERE code = upper(trim(coalesce(p_code, '')));

  IF v_org_id IS NULL THEN
    PERFORM private.record_invite_failure(v_user_id);
    RAISE EXCEPTION '邀请码无效';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.organization_members
    WHERE organization_id = v_org_id
      AND user_id = p_agent_id
      AND role = 'agent'
      AND status = 'active'
  ) THEN
    RAISE EXCEPTION '客服不存在或不可用';
  END IF;

  SELECT id INTO v_conversation_id
  FROM public.conversations
  WHERE organization_id = v_org_id
    AND user_id = v_user_id
    AND agent_id = p_agent_id
    AND status = 'open'
  ORDER BY created_at DESC
  LIMIT 1;

  IF v_conversation_id IS NULL THEN
    INSERT INTO public.conversations(organization_id, user_id, agent_id, status)
    VALUES (v_org_id, v_user_id, p_agent_id, 'open')
    RETURNING id INTO v_conversation_id;
  END IF;
  RETURN v_conversation_id;
END;
$function$;

CREATE INDEX IF NOT EXISTS idx_conversations_organization_id
  ON public.conversations(organization_id);
CREATE INDEX IF NOT EXISTS idx_join_requests_user_id
  ON public.join_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_messages_sender_id
  ON public.messages(sender_id);
CREATE INDEX IF NOT EXISTS idx_organization_members_user_id
  ON public.organization_members(user_id);
