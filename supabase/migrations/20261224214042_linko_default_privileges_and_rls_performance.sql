-- Keep client-role default privileges minimal for future public tables.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
REVOKE TRUNCATE, REFERENCES, TRIGGER, MAINTAIN ON TABLES FROM anon, authenticated;

-- Replace the join-request policy's dependency on the revoked membership helper.
DROP POLICY IF EXISTS join_insert ON public.join_requests;
CREATE POLICY join_insert
ON public.join_requests
FOR INSERT
TO authenticated
WITH CHECK (
  user_id = (SELECT auth.uid())
  AND NOT EXISTS (
    SELECT 1
    FROM public.organization_members AS m
    WHERE m.organization_id = join_requests.organization_id
      AND m.user_id = (SELECT auth.uid())
      AND m.status = 'active'
  )
);

DROP POLICY IF EXISTS conversation_select ON public.conversations;
CREATE POLICY conversation_select
ON public.conversations
FOR SELECT
TO authenticated
USING (
  user_id = (SELECT auth.uid())
  OR agent_id = (SELECT auth.uid())
  OR public.is_org_admin(organization_id)
);

DROP POLICY IF EXISTS join_select ON public.join_requests;
CREATE POLICY join_select
ON public.join_requests
FOR SELECT
TO authenticated
USING (
  user_id = (SELECT auth.uid())
  OR public.is_org_admin(organization_id)
);

DROP POLICY IF EXISTS agent_delete_messages_in_assigned_conversations ON public.messages;
CREATE POLICY agent_delete_messages_in_assigned_conversations
ON public.messages
FOR DELETE
TO authenticated
USING (
  EXISTS (
    SELECT 1
    FROM public.conversations AS c
    WHERE c.id = messages.conversation_id
      AND c.agent_id = (SELECT auth.uid())
  )
);

DROP POLICY IF EXISTS agent_mark_visitor_messages_read ON public.messages;
CREATE POLICY agent_mark_visitor_messages_read
ON public.messages
FOR UPDATE
TO authenticated
USING (
  read_at IS NULL
  AND sender_id <> (SELECT auth.uid())
  AND EXISTS (
    SELECT 1
    FROM public.conversations AS c
    WHERE c.id = messages.conversation_id
      AND c.agent_id = (SELECT auth.uid())
  )
)
WITH CHECK (
  read_at IS NOT NULL
  AND sender_id <> (SELECT auth.uid())
  AND EXISTS (
    SELECT 1
    FROM public.conversations AS c
    WHERE c.id = messages.conversation_id
      AND c.agent_id = (SELECT auth.uid())
  )
);

DROP POLICY IF EXISTS message_insert ON public.messages;
CREATE POLICY message_insert
ON public.messages
FOR INSERT
TO authenticated
WITH CHECK (
  sender_id = (SELECT auth.uid())
  AND public.can_access_conversation(conversation_id)
);

DROP POLICY IF EXISTS member_select ON public.organization_members;
CREATE POLICY member_select
ON public.organization_members
FOR SELECT
TO authenticated
USING (
  user_id = (SELECT auth.uid())
  OR public.is_org_admin(organization_id)
);

DROP POLICY IF EXISTS profile_insert_own ON public.profiles;
CREATE POLICY profile_insert_own
ON public.profiles
FOR INSERT
TO authenticated
WITH CHECK (id = (SELECT auth.uid()));

DROP POLICY IF EXISTS profile_select_own ON public.profiles;
CREATE POLICY profile_select_own
ON public.profiles
FOR SELECT
TO authenticated
USING (id = (SELECT auth.uid()));

DROP POLICY IF EXISTS profile_update_own ON public.profiles;
CREATE POLICY profile_update_own
ON public.profiles
FOR UPDATE
TO authenticated
USING (id = (SELECT auth.uid()))
WITH CHECK (id = (SELECT auth.uid()));

DROP POLICY IF EXISTS agents_manage_assigned_visitor_labels ON public.visitor_labels;
CREATE POLICY agents_manage_assigned_visitor_labels
ON public.visitor_labels
FOR ALL
TO authenticated
USING (
  agent_id = (SELECT auth.uid())
  AND EXISTS (
    SELECT 1
    FROM public.conversations AS c
    WHERE c.user_id = visitor_labels.visitor_id
      AND c.agent_id = (SELECT auth.uid())
  )
)
WITH CHECK (
  agent_id = (SELECT auth.uid())
  AND EXISTS (
    SELECT 1
    FROM public.conversations AS c
    WHERE c.user_id = visitor_labels.visitor_id
      AND c.agent_id = (SELECT auth.uid())
  )
);
