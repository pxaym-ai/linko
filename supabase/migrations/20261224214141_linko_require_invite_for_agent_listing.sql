-- Require the invite code when listing agents. The previous zero-argument
-- SECURITY DEFINER RPC exposed the agent directory to any signed-in visitor.
CREATE OR REPLACE FUNCTION public.get_ace888_agents(p_code text)
RETURNS TABLE(agent_id uuid, nickname text)
LANGUAGE sql
SECURITY DEFINER
SET search_path TO 'public'
AS $function$
  SELECT
    m.user_id,
    COALESCE(NULLIF(TRIM(p.nickname), ''), '客服')
  FROM public.organizations AS o
  JOIN public.organization_members AS m
    ON m.organization_id = o.id
  LEFT JOIN public.profiles AS p
    ON p.id = m.user_id
  WHERE auth.uid() IS NOT NULL
    AND o.code = UPPER(TRIM(p_code))
    AND m.role = 'agent'
    AND m.status = 'active';
$function$;

REVOKE ALL ON FUNCTION public.get_ace888_agents(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_ace888_agents(text) TO authenticated;

-- Remove the unprotected zero-argument endpoint.
DROP FUNCTION IF EXISTS public.get_ace888_agents();
