-- LINKO least-privilege hardening.
-- No rows are deleted or modified by this migration.

-- Organizations: authenticated users may read public metadata, never the invite code.
REVOKE SELECT ON TABLE public.organizations FROM authenticated;
GRANT SELECT (id, name, created_at) ON TABLE public.organizations TO authenticated;

-- Conversations: the client has no legitimate UPDATE operation.
REVOKE UPDATE ON TABLE public.conversations FROM authenticated;
DROP POLICY IF EXISTS conversation_update ON public.conversations;

-- Messages: the agent client only updates read_at to mark visitor messages as read.
REVOKE UPDATE ON TABLE public.messages FROM authenticated;
GRANT UPDATE (read_at) ON TABLE public.messages TO authenticated;

-- Replace the SECURITY DEFINER membership helper in the INSERT policy with
-- a direct own-membership check. The SELECT policy on organization_members
-- already allows a user to see their own membership row.
DROP POLICY IF EXISTS conversation_insert ON public.conversations;
CREATE POLICY conversation_insert
ON public.conversations
FOR INSERT
TO authenticated
WITH CHECK (
  user_id = (SELECT auth.uid())
  AND EXISTS (
    SELECT 1
    FROM public.organization_members AS m
    WHERE m.organization_id = conversations.organization_id
      AND m.user_id = (SELECT auth.uid())
      AND m.status = 'active'
  )
  AND (
    agent_id IS NULL
    OR EXISTS (
      SELECT 1
      FROM public.organization_members AS m
      WHERE m.organization_id = conversations.organization_id
        AND m.user_id = conversations.agent_id
        AND m.role = 'agent'
        AND m.status = 'active'
    )
  )
);

-- This helper is no longer needed by any client policy.
REVOKE EXECUTE ON FUNCTION public.is_active_member(uuid, uuid) FROM authenticated;

-- Remove non-application privileges accidentally present on exposed business tables.
REVOKE TRUNCATE, REFERENCES, TRIGGER, MAINTAIN
ON TABLE
  public.conversations,
  public.join_requests,
  public.linko_test,
  public.messages,
  public.organization_members,
  public.organizations,
  public.profiles,
  public.visitor_labels
FROM anon, authenticated;

-- The leftover test table is not part of the application API.
REVOKE ALL ON TABLE public.linko_test FROM anon, authenticated;
