<?php

declare(strict_types=1);

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Checks\Result\EnforcementMode;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use PHPUnit\Framework\TestCase;

require_once __DIR__.'/../Support/AssessmentResponse.php';

/**
 * Exercise the public screen() path including JSON decoding and request
 * correlation. No test constructs an assessment from a partial array.
 */
final class AssessmentResultTest extends TestCase
{
    private const array CONTEXT = [
        'action' => 'auth.register',
        'channel' => 'web',
        'attempt_id' => 'signup_10',
        'flow_id' => 'flow_10',
    ];

    /**
     * Model the response at the HTTP boundary. Guzzle still builds and
     * submits a real PSR-7 request, but the handler never opens a socket.
     *
     * @param array<string, mixed> $receipt Document returned by the handler.
     */
    private function site(array $receipt): Shield
    {
        $response = new Response(
            status: 200,
            headers: ['X-Shield-Contract' => '2.0'],
            body: json_encode($receipt, JSON_THROW_ON_ERROR),
        );
        $handler = HandlerStack::create(new MockHandler([$response]));

        return Shield::connect(
            apiKey: str_repeat('k', 48),
            baseUrl: 'https://api.example/s/'.str_repeat('c', 64),
            mode: 'enforce',
            http: new Client(['handler' => $handler]),
        );
    }

    /**
     * A business limit is a successful API call. Its delay, localized text
     * and stable reasons remain separate from the transport retry policy.
     */
    public function testLimitRetainsIdentityAndEvidenceWithoutPublishingRawFields(): void
    {
        $site = $this->site([
            'decision' => 'limit',
            'retry_after_seconds' => 30,
            'message' => 'Try later',
            'reason_codes' => ['VELOCITY'],
        ] + AssessmentResponse::forAttempt(self::CONTEXT));

        $result = $site->checks->screen(email: 'reader@example.org', context: self::CONTEXT);

        self::assertFalse(property_exists($result, 'data'));
        self::assertSame('test', $result->id);
        self::assertTrue($result->context->matches('auth.register', 'signup_10', 'flow_10'));
        self::assertFalse($result->context->matches('auth.register', 'signup_11', 'flow_10'));
        self::assertSame(Decision::Limit, $result->verdict->decision);
        self::assertSame(EnforcementMode::Enforce, $result->verdict->mode);
        self::assertSame(30, $result->verdict->retryAfterSeconds);
        self::assertFalse($result->verdict->permits(new DateTimeImmutable()));
        self::assertSame('Try later', $result->explanation->message);
        self::assertSame(['VELOCITY'], $result->explanation->reasonCodes);
        self::assertSame(0, $result->risk->breakdown->email);
        self::assertSame('passed', $result->evidence->checks[0]->status);
    }

    /**
     * A missing score always stays distinct from a measured zero.
     * A site can display this state without guessing from a missing key.
     */
    public function testUnassessedStepDoesNotInventMeasurements(): void
    {
        $site = $this->site([
            'assessment_status' => 'not_assessed',
            'risk_score' => null,
            'risk_band' => null,
            'risk' => null,
        ] + AssessmentResponse::forAttempt(self::CONTEXT));

        $result = $site->checks->screen(ip: '192.0.2.9', context: self::CONTEXT);

        self::assertSame('not_assessed', $result->risk->status);
        self::assertNull($result->risk->score);
        self::assertNull($result->risk->band);
        self::assertNull($result->risk->breakdown);
    }

    /**
     * A required field disappearing from the reply must never trigger
     * a synthetic message, default language or empty collection.
     */
    public function testIncompleteRepliesDoNotReachTheApplication(): void
    {
        foreach (['message', 'language', 'assessment_id', 'checks', 'reason_codes', 'confidence'] as $name) {
            $receipt = AssessmentResponse::forAttempt(self::CONTEXT);
            unset($receipt[$name]);

            try {
                $this->site($receipt)->checks->screen(ip: '192.0.2.9', context: self::CONTEXT);
                self::fail('Missing field was accepted: '.$name);
            } catch (ShieldException $failure) {
                self::assertSame('invalid_response', $failure->getMessage());
            }
        }
    }
}
