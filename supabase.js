const { createClient } = require("@supabase/supabase-js");

const url = process.env.SUPABASE_URL || "";
const anonKey = process.env.SUPABASE_ANON_KEY || "";
const configured = Boolean(url && anonKey);

function createSupabase(accessToken) {
  if (!configured) throw new Error("Supabase is not configured.");
  return createClient(url, anonKey, {
    auth: {
      autoRefreshToken: false,
      detectSessionInUrl: false,
      persistSession: false,
    },
    ...(accessToken ? { global: { headers: { Authorization: `Bearer ${accessToken}` } } } : {}),
  });
}

module.exports = { configured, createSupabase };
