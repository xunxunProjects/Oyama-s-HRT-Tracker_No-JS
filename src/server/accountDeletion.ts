import type { Env } from './env';
import { ensureCommunityVoteSchema } from './communityVoteServer';
import { logDeletion } from './userHelpers';

/**
 * Deletes a user's account and every row tied to it in one batch.
 *
 * Shared by the JSON API self-delete route and the No-JavaScript account page
 * so both paths remove the same tables in the same order.
 */
export async function deleteOwnAccount(
    env: Env,
    userId: string,
    username: string,
    createdAt: number | null,
): Promise<void> {
    const deletedAt = Math.floor(Date.now() / 1000);
    const usernameKey = username.toLowerCase();
    await ensureCommunityVoteSchema(env);
    await env.DB.batch([
        env.DB.prepare('DELETE FROM dosage_shares WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM content WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM nojs_doses WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM passkeys WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM backup_codes WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM f2f_cli_codes WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM community_vote_ballots WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM hrt_devices WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM hrt_trusted_ips WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM hrt_pair_requests WHERE user_id = ?').bind(userId),
        env.DB.prepare('DELETE FROM login_backoff WHERE account = ?').bind(usernameKey),
        env.DB.prepare('DELETE FROM hrt_holds WHERE username_key = ?').bind(usernameKey),
        env.DB.prepare(
            "UPDATE f2f_keys SET status = 'revoked', public_key = '', revoked_at = ?, updated_at = ? WHERE user_id = ?",
        ).bind(deletedAt, deletedAt, userId),
        env.DB.prepare(
            "UPDATE f2f_seats SET status = 'deleted', deleted_at = ?, updated_at = ? WHERE user_id = ?",
        ).bind(deletedAt, deletedAt, userId),
        env.DB.prepare('DELETE FROM users WHERE id = ?').bind(userId),
    ]);
    try {
        await env.AVATAR_BUCKET.delete(`hrt-tracker-user-avatar/${userId}`);
    } catch {
        // Avatar cleanup is best-effort; the account row is already gone.
    }
    await logDeletion(env, 'self', createdAt);
}
