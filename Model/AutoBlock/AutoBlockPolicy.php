<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\AutoBlock;

use MageLion\AiSentinel\Api\AutoBlockVerifierInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Config\Source\AiVerdict;
use MageLion\AiSentinel\Model\Mitigation\BlockSafeguards;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * The checks every automatic block goes through, for IPs and for rules alike: AI verdict, claimed
 * search-engine bots, verifiers, circuit breaker (shared by IPs and rules) and the duration by
 * repetition. Each check returns why the block must be left to a human, or null.
 */
class AutoBlockPolicy
{
    /**
     * @param Config $config
     * @param BlockSafeguards $safeguards
     * @param MitigationStorage $mitigationStorage
     * @param LoggerInterface $logger
     * @param AutoBlockVerifierInterface[] $verifiers
     */
    public function __construct(
        private readonly Config $config,
        private readonly BlockSafeguards $safeguards,
        private readonly MitigationStorage $mitigationStorage,
        private readonly LoggerInterface $logger,
        private readonly array $verifiers = []
    ) {
    }

    /**
     * Returns the configured auto-block verifiers.
     *
     * @return AutoBlockVerifierInterface[] By code.
     */
    public function getVerifiers(): array
    {
        return $this->verifiers;
    }

    /**
     * Checks that the AI verdict allows an automatic block.
     *
     * @param array|null $verdict Validated AI verdict of the subject.
     * @param string[] $verdicts Verdicts that qualify (malicious, or also suspicious for user agents).
     * @param bool $checkRecommendation Apply the "AI must recommend blocking" setting (IPs only).
     * @return string|null
     */
    public function checkAiVerdict(
        ?array $verdict,
        array $verdicts = [AiVerdict::MALICIOUS],
        bool $checkRecommendation = true
    ): ?string {
        if ($verdict === null) {
            return (string)__('No valid AI analysis: automatic blocking needs the AI verdict.');
        }
        if (!in_array($verdict['verdict'], $verdicts, true)) {
            return (string)__('The AI rated it "%1", not malicious.', $verdict['verdict']);
        }
        if ((float)$verdict['confidence'] < $this->config->getAutoBlockMinConfidence()) {
            return (string)__(
                'The AI confidence (%1) is below the minimum (%2).',
                $verdict['confidence'],
                $this->config->getAutoBlockMinConfidence()
            );
        }
        if ($checkRecommendation
            && $this->config->isAutoBlockAiRecommendationRequired()
            && ($verdict['recommended_action'] ?? '') !== 'block'
        ) {
            return (string)__(
                'The AI did not recommend blocking it (it recommended "%1").',
                $verdict['recommended_action'] ?? '-'
            );
        }
        return null;
    }

    /**
     * Refuses traffic that claims to be a search engine or link-preview bot.
     *
     * @param string|null $userAgent
     * @return string|null
     */
    public function checkProtectedBot(?string $userAgent): ?string
    {
        return $this->safeguards->isProtectedBot($userAgent)
            ? (string)__('Its traffic claims to be a search engine or link-preview bot: never blocked automatically.')
            : null;
    }

    /**
     * Refuses bot names that are HTTP library names used by legitimate integrations.
     *
     * @param string $token Lowercase bot name.
     * @return string|null
     */
    public function checkLibraryToken(string $token): ?string
    {
        return $this->safeguards->looksLikeLibrary($token)
            ? (string)__(
                '"%1" is an HTTP library name that legitimate integrations may use: never blocked automatically.',
                $token
            )
            : null;
    }

    /**
     * Runs the independent verifiers that apply to the alert source.
     *
     * @param array $alert
     * @param array $subject IP subject.
     * @return string|null
     */
    public function checkVerifiers(array $alert, array $subject): ?string
    {
        $verified = 0;
        foreach ($this->verifiers as $verifier) {
            if (!$verifier instanceof AutoBlockVerifierInterface || !$this->supports($verifier, $alert)) {
                continue;
            }
            try {
                $refusal = $verifier->verify($alert, $subject);
            } catch (Throwable $exception) {
                $refusal = (string)__('A verification failed: %1', $exception->getMessage());
            }
            if ($refusal !== null) {
                return $refusal;
            }
            $verified++;
        }
        if ($verified === 0) {
            // The webhook evidence alone is authored by whoever knows the secret: never enough to act.
            return (string)__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'No independent verification is enabled for the "%1" source: automatic blocking needs one. A human must decide.',
                $alert['source_code'] ?? '?'
            );
        }
        return null;
    }

    /**
     * Tells whether a verifier applies to the alert, treating failures as not applying.
     *
     * @param AutoBlockVerifierInterface $verifier
     * @param array $alert
     * @return bool A verifier that cannot even say whether it applies does not count as applying.
     */
    private function supports(AutoBlockVerifierInterface $verifier, array $alert): bool
    {
        try {
            return $verifier->supports($alert);
        } catch (Throwable $exception) {
            $this->logger->error('Auto-block verifier failed on supports(): ' . $exception->getMessage());
            return false;
        }
    }

    /**
     * Refuses the block when the hourly limit of automatic blocks is reached.
     *
     * @return string|null
     */
    public function checkCircuitBreaker(): ?string
    {
        $statuses = $this->config->isAutoBlockLive()
            ? [MitigationStorage::STATUS_ACTIVE, MitigationStorage::STATUS_EXPIRED, MitigationStorage::STATUS_REVOKED]
            : [MitigationStorage::STATUS_DRY_RUN];
        $max = $this->config->getAutoBlockMaxPerHour();
        if ($this->mitigationStorage->countAutomaticSince($statuses, 3600) >= $max) {
            $this->logger->warning(sprintf('Automatic blocking circuit breaker: %d blocks in the last hour.', $max));
            return (string)__(
                'Circuit breaker: already %1 automatic blocks in the last hour. A human must decide.',
                $max
            );
        }
        return null;
    }

    /**
     * Returns the block duration, longer for repeat offenders.
     *
     * @param string $target
     * @param string $value
     * @return int Hours: longer for values blocked before (repeat offenders).
     */
    public function ttlFor(string $target, string $value): int
    {
        $steps = $this->config->getAutoBlockTtlSteps();
        $previous = $this->mitigationStorage->countPrevious($target, $value);
        return $steps[min($previous, count($steps) - 1)];
    }

    /**
     * Returns the user agent reported for an IP in the evidence.
     *
     * @param string $ip
     * @param Evidence $evidence
     * @return string|null User agent of the IP's traffic ("" = none sent), if the source reported it.
     */
    public function userAgentOf(string $ip, Evidence $evidence): ?string
    {
        foreach ($evidence->getProfiles() as $profile) {
            if ($profile['ip'] === $ip) {
                return $profile['user_agent'];
            }
        }
        return null;
    }
}
