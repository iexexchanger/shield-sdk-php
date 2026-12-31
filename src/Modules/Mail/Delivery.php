<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use InvalidArgumentException;

/**
 * Convert trusted mail gateway outcomes into API fields. Verify the provider signature
 * and match the original send before calling these helpers. Keep message content,
 * recipient addresses and SMTP transcripts local.
 *
 * @internal
 */
final class Delivery
{
    /**
     * Validate the enhanced code before classifying it. Only 5.1.1
     * identifies an invalid recipient. Check mailbox capacity, policy and
     * routing cases before the general temporary and other categories so
     * a transport problem cannot be mistaken for an invalid address.
     *
     * @return array{delivery_status:string,delivery_category:string}
     */
    public static function bounce(#[\SensitiveParameter] string $status): array
    {
        if (!preg_match('/^[45]\.[0-7]\.[0-9]{1,3}$/D', $status)) {
            throw new InvalidArgumentException('mail_bounce_code');
        }

        $category = match (true) {
            $status === '5.1.1' => 'invalid_recipient',
            in_array($status, ['4.2.2', '5.2.2'], true) => 'mailbox_full',
            $status[2] === '7' => 'policy',
            $status[2] === '4' => 'routing',
            $status[0] === '4' => 'temporary',
            default => 'other_bounce',
        };

        return ['delivery_status' => $status, 'delivery_category' => $category];
    }

    /**
     * Validate the three identifiers before joining them with the project scope. Separate
     * sender and template inputs by purpose so identical strings yield independent
     * references. Return only the prefixed digests needed by the event schema.
     *
     * @return array{sender_ref:string,template_ref:string}
     */
    public static function deliveryReferences(
        #[\SensitiveParameter]
        string $secret,
        string $project,
        #[\SensitiveParameter]
        string $sender,
        string $template,
    ): array {
        if (strlen($secret) < 32) {
            throw new InvalidArgumentException('mail_secret');
        }

        foreach ([$project, $sender, $template] as $value) {
            if ($value === '' || str_contains($value, "\0") || strlen($value) > 256) {
                throw new InvalidArgumentException('mail_route');
            }
        }

        $context = "shield.delivery.v1\0".$project."\0";

        return [
            'sender_ref' => 'sr_'.substr(hash_hmac('sha256', $context."sender\0".$sender, $secret), 0, 32),
            'template_ref' => 'tpl_'.substr(hash_hmac('sha256', $context."template\0".$template, $secret), 0, 32),
        ];
    }

    /**
     * Require sender and template references together and only on email.sent. Restrict
     * status and category to bounces. When both are present, recompute the category from the
     * status to reject contradictory delivery evidence.
     *
     * @param array<string, mixed> $event Event fields before delivery-specific validation.
     */
    public static function accepts(#[\SensitiveParameter] array $event): bool
    {
        $type = $event['type'] ?? null;

        if (array_key_exists('sender_ref', $event) || array_key_exists('template_ref', $event)) {
            if ($type !== 'email.sent'
                || !is_string($event['sender_ref'] ?? null)
                || !is_string($event['template_ref'] ?? null)
                || !preg_match('/^sr_[0-9a-f]{32}$/D', $event['sender_ref'])
                || !preg_match('/^tpl_[0-9a-f]{32}$/D', $event['template_ref'])) {
                return false;
            }
        }

        if ($type !== 'email.bounced') {
            return !array_key_exists('delivery_status', $event)
                && !array_key_exists('delivery_category', $event);
        }

        if (!array_key_exists('delivery_status', $event)) {
            return in_array($event['delivery_category'] ?? null, [
                'spf', 'dkim', 'dmarc', 'reputation', 'policy', 'routing', 'other_bounce',
            ], true);
        }

        if (!is_string($event['delivery_status'])) {
            return false;
        }

        try {
            $expected = self::bounce($event['delivery_status'])['delivery_category'];
        } catch (InvalidArgumentException) {
            return false;
        }

        return !array_key_exists('delivery_category', $event)
            || $event['delivery_category'] === $expected;
    }
}
