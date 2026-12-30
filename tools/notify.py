"""
Slack Notifier
Sends rich incident summaries and interactive approval buttons to Slack.
"""
import base64
import json
import os
import time
from typing import Optional
from urllib.parse import unquote

import httpx
import structlog

from services.approval_store import (
    ApprovalExpiryNotices,
    format_duration,
    format_utc,
    reference_expiry,
)
from services.pii_scrubber import scrub_text
from services.org_context import current_org_id

log = structlog.get_logger()

SEVERITY_EMOJI = {
    "info": "ℹ️",
    "warning": "⚠️",
    "critical": "🔴",
}

# Shown in place of the buttons when the approval command contains text that
# scrub_text redacts: the approver could not see everything the button would run.
UNAPPROVABLE_NOTE = (
    "🔒 This command contains text that looks like a secret, so it is shown redacted "
    "above and cannot be approved from Slack: an approver must be able to read "
    "everything a button runs. Check the full command where it was generated, and "
    "run it yourself or ask for a version that does not embed the secret."
)

# Shown in place of the buttons when the approval command contains a backtick: the
# approver sees a lookalike, but a shell runs the backtick as command substitution.
BACKTICK_NOTE = (
    "🔒 This command contains a backtick, which a shell runs as command substitution. "
    "It is shown as \uff40 above, so it cannot be approved from Slack: what an approver "
    "reads must be exactly what a button runs."
)

# Shown in place of the buttons when the command is readable but their value would be too long.
VALUE_TOO_LONG_NOTE = (
    "🔒 This command is shown in full above, but together with its organisation and incident "
    "IDs it is too long for a Slack button to carry, so it cannot be approved from Slack. "
    "Check it and run it yourself, or ask for a shorter version."
)


def _clip(text, limit: int) -> str:
    """Redact first, then shorten: a cut can split a secret so that no pattern matches it."""
    return slack_truncate(scrub_text(str(text or "")), limit)


SLACK_TEXT_LIMIT = 3000  # Slack rejects a longer text object
SLACK_VALUE_LIMIT = 2000  # Slack rejects a longer button value
PENDING_COMMAND = "*Pending command:*\n```"
PENDING_REDACTED = "*Pending command (redacted):*\n```"
# Notes on cut text ({} is the number of characters cut); the first is clip_output's marker.
CUT_NOTE = "\n\u2026[truncated {} characters]\u2026"
TOO_LONG_NOTE = "```\n\u2026[{} characters not shown; a command this long cannot be approved]"


def slack_escape(text: str) -> str:
    """Escape the three characters Slack decodes in mrkdwn, so text cannot form a link."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_truncate(text: str, limit: int) -> str:
    """Longest prefix of text that still fits in limit characters once escaped; no entity is cut."""
    size = 0
    for index, char in enumerate(text):
        size += len(slack_escape(char))
        if size > limit:
            return text[:index]
    return text


def slack_cut(text: str, limit: int, note: str) -> str:
    """Escaped head of text plus note naming how much was cut, together within limit."""
    kept = slack_truncate(text, limit - len(note.format(len(text))))
    return slack_escape(kept) + note.format(len(text) - len(kept))


def mrkdwn_text(text: str) -> dict:
    """A mrkdwn text object Slack does not auto-parse: a bare @channel or @here stays text."""
    return {"type": "mrkdwn", "text": text, "verbatim": True}


def neutralise_backticks(value: object) -> str:
    """Show backticks as a lookalike, so a value cannot open or close a code span or block."""
    # FULLWIDTH GRAVE ACCENT is, like the backtick, not a word character: the scrubber's
    # \b-anchored patterns see the same boundaries whichever of the two surrounds a secret.
    return str(value).replace("`", "\uff40")


class SlackNotifier:
    def _webhook_url(self) -> str:
        return os.getenv("SLACK_WEBHOOK_URL", "")

    def _approval_channel(self) -> str:
        return os.getenv("SLACK_APPROVAL_CHANNEL", "#devops")

    def _bot_token(self) -> str:
        return os.getenv("SLACK_BOT_TOKEN", "")

    async def send_message(
        self,
        message: str,
        severity: str = "info",
        resolved: bool = False,
        requires_approval: bool = False,
        approval_command: Optional[str] = None,
        incident_id: Optional[str] = None,
        postmortem_url: Optional[str] = None,
    ) -> bool:
        """Post to Slack; True only when Slack accepted the message."""
        if not self._webhook_url():
            log.warning("SLACK_WEBHOOK_URL not set — skipping notification")
            return False

        message = scrub_text(message)
        # Escaped here only: the expiry notice stores `message` and re-posts it.
        section = slack_escape(message)
        if len(section) > SLACK_TEXT_LIMIT:
            section = slack_cut(message, SLACK_TEXT_LIMIT, CUT_NOTE)

        emoji = "✅" if resolved else SEVERITY_EMOJI.get(severity, "ℹ️")
        status_text = "RESOLVED" if resolved else severity.upper()

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{emoji} DevOps AI Agent — {status_text}",
                },
            },
            {
                "type": "section",
                "text": mrkdwn_text(section),
            },
        ]

        if postmortem_url:
            link = f"<{slack_escape(postmortem_url)}|Postmortem>"
            address = unquote(postmortem_url)
            # Left out when its ids hold what scrub_text redacts, or when Slack would refuse the length.
            if scrub_text(address) == address and len(link) <= SLACK_TEXT_LIMIT:
                blocks.append({"type": "section", "text": mrkdwn_text(link)})

        shown_command = scrub_text(approval_command) if approval_command else ""
        # Buttons only for a command the approver can read in full (GHSA-6ghq-cqfg-6mf3),
        # exactly as it runs (no backtick shown as a lookalike) and whole: Approve would
        # otherwise run text the approver cannot see.
        readable = bool(approval_command) and shown_command == approval_command
        header = PENDING_COMMAND if readable else PENDING_REDACTED
        shown = neutralise_backticks(shown_command)
        room = SLACK_TEXT_LIMIT - len(header)
        fits = len(slack_escape(shown)) + len("```") <= room
        approvable = requires_approval and readable and "`" not in shown_command and fits
        if approvable:
            value = json.dumps(
                {
                    "org_id": current_org_id(),
                    "incident_id": incident_id or "PENDING",
                    "command": base64.b64encode(approval_command.encode()).decode(),
                }
            )
            # The finished value is measured: neither id has a length bound.
            approvable = len(value) <= SLACK_VALUE_LIMIT
        if requires_approval and approval_command:
            if approvable:
                blocks.append({
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "✅ Approve & Execute"},
                            "style": "primary",
                            "action_id": "approve_action",
                            "value": value,
                        },
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "❌ Reject"},
                            "style": "danger",
                            "action_id": "reject_action",
                            "value": value,
                        },
                    ],
                })
            if fits:
                pending = f"{header}{slack_escape(shown)}```"
            else:
                pending = header + slack_cut(shown, room, TOO_LONG_NOTE)
            blocks.append({"type": "section", "text": mrkdwn_text(pending)})
            # One note says why there are no buttons; a redacted command gets only its own.
            if not readable:
                log.warning("approval_buttons_withheld", reason="command_contains_redacted_text")
                blocks.append({"type": "context", "elements": [mrkdwn_text(UNAPPROVABLE_NOTE)]})
            elif "`" in shown_command:
                log.warning("approval_buttons_withheld", reason="command_contains_backtick")
                blocks.append({"type": "context", "elements": [mrkdwn_text(BACKTICK_NOTE)]})
            elif fits and not approvable:
                log.warning("approval_buttons_withheld", reason="button_value_too_long")
                blocks.append({"type": "context", "elements": [mrkdwn_text(VALUE_TOO_LONG_NOTE)]})
            expires_at = reference_expiry(approval_command)
            # Only a request that can be answered is promised a notice when it expires.
            if approvable and expires_at is not None:
                blocks.append({
                    "type": "context",
                    "elements": [
                        mrkdwn_text(
                            f"⌛ Expires at {format_utc(expires_at)} "
                            f"(in {format_duration(expires_at - int(time.time()))}). "
                            "The channel is told if nobody answers by then."
                        )
                    ],
                })

        payload = {"blocks": blocks}

        async with httpx.AsyncClient(timeout=10) as client:
            try:
                response = await client.post(self._webhook_url(), json=payload)
            except Exception as e:
                log.error("Slack notification failed", error=str(e))
                return False
        if not response.is_success:
            # Not raise_for_status(): its message contains the webhook URL, which lets anyone post.
            log.error("Slack notification failed", status_code=response.status_code)
            return False

        if approvable and reference_expiry(approval_command) is not None:
            try:
                ApprovalExpiryNotices().track(approval_command, message)
            except Exception as e:
                log.warning("approval_expiry_tracking_failed", error=str(e))
        return True

    async def send_approval_request(
        self,
        description: str,
        command: str,
        encoded: str,
        incident_id: Optional[str] = None,
    ) -> bool:
        return await self.send_message(
            f"*Action requires approval:*\n{description}\n\n```{neutralise_backticks(command)}```",
            severity="warning",
            requires_approval=True,
            approval_command=command,
            incident_id=incident_id,
        )

    async def send_resolution(
        self, incident_id: str, result: dict, postmortem_url: Optional[str] = None
    ) -> bool:
        resolved = result.get("resolved", False)
        actions = result.get("actions", [])
        diagnosis = result.get("diagnosis", "")

        action_summary = ""
        if actions:
            successful = [a for a in actions if not a.get("result", {}).get("error")]
            action_summary = f"\n*Actions taken ({len(successful)}/{len(actions)} successful):*\n"
            for a in actions[:5]:
                tool = neutralise_backticks(a.get("tool", ""))
                res = a.get("result", {})
                ok = "✅" if not res.get("error") else "❌"
                action_summary += f"{ok} `{tool}`\n"

        message = (
            f"*Incident:* `{neutralise_backticks(incident_id)}`\n"
            f"*Status:* {'✅ Resolved' if resolved else '⚠️ Needs attention'}\n\n"
            f"{neutralise_backticks(_clip(diagnosis, 800))}"
            f"{action_summary}"
        )

        return await self.send_message(
            message,
            severity="info" if resolved else "warning",
            resolved=resolved,
            postmortem_url=postmortem_url,
        )

    async def send_error(self, incident_id: str, error: str) -> bool:
        return await self.send_message(
            f"*Agent error for incident `{neutralise_backticks(incident_id)}`:*\n"
            f"```{neutralise_backticks(error)}```\n\nEscalating to on-call.",
            severity="critical",
        )

    async def send_escalation(
        self,
        incident_id: str,
        org_id: str,
        summary: str,
        reasons: list,
        description: str,
        duration_minutes: float = 0,
        priority: str = "high",
    ) -> bool:
        """Notify team that incident requires human intervention / ticket created."""
        reason_labels = {
            "timeout_unresolved": "⏱️ Exceeded time limit",
            "unresolved": "❌ Unresolved",
            "database_issue": "🗄️ Database issue",
            "agent_error": "💥 Agent error",
            "not_grounded": "⚠️ Insufficient evidence",
            "max_steps_reached": "🔄 Max steps reached",
        }
        reason_text = "\n".join(
            f"• {neutralise_backticks(reason_labels.get(r, r))}" for r in reasons
        )
        ticket_note = ""
        if os.getenv("JIRA_ENABLED", "false").lower() == "true":
            ticket_note += "\n_Jira ticket may have been created._"
        if os.getenv("ZOHO_ENABLED", "false").lower() == "true":
            ticket_note += "\n_Zoho Desk ticket may have been created._"

        message = (
            f"*🎫 ESCALATION — Human intervention required*\n\n"
            f"*Incident:* `{neutralise_backticks(incident_id)}`\n"
            f"*Org:* `{neutralise_backticks(org_id)}`\n"
            f"*Priority:* {neutralise_backticks(priority.upper())}\n"
            f"*Duration:* {duration_minutes:.1f} min (timeout: {os.getenv('ESCALATION_TIMEOUT_MINUTES', '10')} min)\n\n"
            f"*Reasons:*\n{reason_text}\n\n"
            f"*Summary:* {neutralise_backticks(scrub_text(summary))}\n\n"
            f"*Details:*\n{neutralise_backticks(_clip(description, 1500))}"
            f"{ticket_note}"
        )
        return await self.send_message(message, severity="critical", resolved=False)

    async def send_fix_suggestion(
        self,
        title: str,
        description: str,
        commands: list,
        config_snippets: Optional[list] = None,
        verification_steps: Optional[list] = None,
    ) -> bool:
        """Notify team of a validated non-destructive fix suggestion from Claude."""
        cmd_text = "\n".join(f"• `{neutralise_backticks(c)}`" for c in commands[:8])
        config_text = ""
        if config_snippets:
            config_text = "\n*Config changes:*\n" + "\n".join(
                f"```{neutralise_backticks(_clip(s, 500))}```" for s in config_snippets[:2]
            )
        verify_text = ""
        if verification_steps:
            verify_text = "\n*Verify:*\n" + "\n".join(
                f"• {neutralise_backticks(s)}" for s in verification_steps[:5]
            )

        message = (
            f"*Suggested fix (non-destructive):* {neutralise_backticks(scrub_text(title))}\n\n"
            f"{neutralise_backticks(scrub_text(description))}\n\n"
            f"*Commands to run:*\n{cmd_text}"
            f"{config_text}"
            f"{verify_text}"
        )
        return await self.send_message(message, severity="info", resolved=False)
