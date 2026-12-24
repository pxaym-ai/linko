-- Replace the temporary agent display label with the public-facing name.
-- Keep the existing agent account, conversations, and message history unchanged.
DO $$
DECLARE changed_rows integer;
BEGIN
  UPDATE public.profiles
  SET nickname = '在线客服'
  WHERE nickname = '测试客服'
    AND id IN (
      SELECT m.user_id
      FROM public.organization_members m
      WHERE m.role = 'agent' AND m.status = 'active'
    );
  GET DIAGNOSTICS changed_rows = ROW_COUNT;
  IF changed_rows <> 1 THEN
    RAISE EXCEPTION 'Expected exactly one active test agent to rename; changed % rows', changed_rows;
  END IF;
END
$$;
