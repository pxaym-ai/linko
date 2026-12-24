import { createClient } from "npm:@supabase/supabase-js@2.121.0";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

function json(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}

function getKeyMap(name: string): Record<string, string> {
  const raw = Deno.env.get(name);
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { return {}; }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const url = Deno.env.get("SUPABASE_URL");
  const publishableKey = getKeyMap("SUPABASE_PUBLISHABLE_KEYS").default
    ?? Deno.env.get("SUPABASE_ANON_KEY");
  const secretKey = getKeyMap("SUPABASE_SECRET_KEYS").default
    ?? Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !publishableKey || !secretKey) {
    return json({ error: "Server configuration unavailable" }, 500);
  }

  const authHeader = req.headers.get("Authorization");
  const bearer = authHeader?.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!bearer) return json({ error: "Authentication required" }, 401);

  const userClient = createClient(url, publishableKey, {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { headers: { Authorization: `Bearer ${bearer}` } },
  });
  const { data: userData, error: userError } = await userClient.auth.getUser(bearer);
  if (userError || !userData.user) return json({ error: "Invalid session" }, 401);
  const user = userData.user;

  const admin = createClient(url, secretKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: "Invalid JSON" }, 400); }

  const conversationId = typeof body.conversationId === "string" ? body.conversationId : "";
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(conversationId)) {
    return json({ error: "Invalid conversation" }, 400);
  }

  const { data: conversation, error: conversationError } = await admin
    .from("conversations")
    .select("id, agent_id, organization_id")
    .eq("id", conversationId)
    .maybeSingle();
  if (conversationError) return json({ error: "Unable to verify conversation" }, 500);
  if (!conversation || conversation.agent_id !== user.id) return json({ error: "Not authorized for this conversation" }, 403);

  const { data: membership, error: membershipError } = await admin
    .from("organization_members")
    .select("user_id")
    .eq("organization_id", conversation.organization_id)
    .eq("user_id", user.id)
    .eq("role", "agent")
    .eq("status", "active")
    .maybeSingle();
  if (membershipError) return json({ error: "Unable to verify agent access" }, 500);
  if (!membership) return json({ error: "Active agent membership required" }, 403);

  const { data: messages, error: messagesError } = await admin
    .from("messages")
    .select("id, content")
    .eq("conversation_id", conversationId);
  if (messagesError) return json({ error: "Unable to load chat messages" }, 500);

  const prefix = conversationId + "/";
  const imagePaths = (messages ?? [])
    .map((message) => typeof message.content === "string" && message.content.startsWith("IMAGE:")
      ? message.content.slice(6)
      : null)
    .filter((path): path is string => Boolean(path)
      && path!.startsWith(prefix)
      && !path!.includes("..")
      && path!.indexOf("/", prefix.length) === -1
      && /\.(?:jpg|jpeg|png|webp|gif)$/i.test(path!));

  // Delete Storage objects first. If Storage reports an error, keep the message
  // rows so the operation can be retried instead of silently orphaning files.
  for (let i = 0; i < imagePaths.length; i += 100) {
    const batch = imagePaths.slice(i, i + 100);
    const { error } = await admin.storage.from("chat-images").remove(batch);
    if (error) return json({ error: "Image cleanup failed; chat messages were not deleted. Please retry." }, 502);
  }

  const { data: deletedRows, error: deleteError } = await admin
    .from("messages")
    .delete()
    .eq("conversation_id", conversationId)
    .select("id");
  if (deleteError) return json({ error: "Images were cleaned but message deletion failed; please retry." }, 500);

  return json({
    success: true,
    deletedMessages: deletedRows?.length ?? 0,
    deletedImages: imagePaths.length,
  });
});
