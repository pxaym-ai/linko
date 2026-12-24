-- Preserve failed invite-attempt counters when a visitor calls the
-- conversation-start RPC directly with an invalid code.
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
