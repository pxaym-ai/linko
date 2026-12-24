-- Serialize invite-code checks per user to prevent concurrent requests from
-- racing past the per-user failed-attempt threshold.
CREATE OR REPLACE FUNCTION private.lock_invite_attempts(p_user_id uuid)
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(p_user_id::text, 0)
  );
$function$;
REVOKE ALL ON FUNCTION private.lock_invite_attempts(uuid) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.verify_invite_code(p_code text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE v_valid boolean; v_user_id uuid := auth.uid();
BEGIN
  IF v_user_id IS NULL THEN RETURN false; END IF;
  PERFORM private.lock_invite_attempts(v_user_id);
  IF private.is_invite_rate_limited(v_user_id) THEN
    RAISE EXCEPTION '请求过于频繁，请 10 分钟后重试';
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.organizations
    WHERE upper(code) = upper(trim(coalesce(p_code, '')))) INTO v_valid;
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
DECLARE v_user_id uuid := auth.uid(); v_valid boolean;
BEGIN
  IF v_user_id IS NULL THEN RAISE EXCEPTION '请先登录'; END IF;
  PERFORM private.lock_invite_attempts(v_user_id);
  IF private.is_invite_rate_limited(v_user_id) THEN
    RAISE EXCEPTION '请求过于频繁，请 10 分钟后重试';
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.organizations
    WHERE code = upper(trim(coalesce(p_code, '')))) INTO v_valid;
  IF NOT v_valid THEN
    PERFORM private.record_invite_failure(v_user_id);
    RETURN;
  END IF;
  RETURN QUERY
  SELECT m.user_id, coalesce(nullif(trim(p.nickname), ''), '客服')
  FROM public.organizations o
  JOIN public.organization_members m ON m.organization_id = o.id
  LEFT JOIN public.profiles p ON p.id = m.user_id
  WHERE o.code = upper(trim(p_code)) AND m.role = 'agent' AND m.status = 'active';
END;
$function$;

CREATE OR REPLACE FUNCTION public.start_guest_conversation(p_code text, p_agent_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE v_org_id uuid; v_conversation_id uuid; v_user_id uuid := auth.uid();
BEGIN
  IF v_user_id IS NULL THEN RAISE EXCEPTION '请先登录'; END IF;
  PERFORM private.lock_invite_attempts(v_user_id);
  IF private.is_invite_rate_limited(v_user_id) THEN
    RAISE EXCEPTION '请求过于频繁，请 10 分钟后重试';
  END IF;
  SELECT id INTO v_org_id FROM public.organizations
  WHERE code = upper(trim(coalesce(p_code, '')));
  IF v_org_id IS NULL THEN
    PERFORM private.record_invite_failure(v_user_id);
    RETURN NULL;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.organization_members
    WHERE organization_id = v_org_id AND user_id = p_agent_id
      AND role = 'agent' AND status = 'active'
  ) THEN RAISE EXCEPTION '客服不存在或不可用'; END IF;
  SELECT id INTO v_conversation_id FROM public.conversations
  WHERE organization_id = v_org_id AND user_id = v_user_id
    AND agent_id = p_agent_id AND status = 'open'
  ORDER BY created_at DESC LIMIT 1;
  IF v_conversation_id IS NULL THEN
    INSERT INTO public.conversations(organization_id, user_id, agent_id, status)
    VALUES (v_org_id, v_user_id, p_agent_id, 'open')
    RETURNING id INTO v_conversation_id;
  END IF;
  RETURN v_conversation_id;
END;
$function$;
