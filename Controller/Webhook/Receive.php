<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Webhook;

use MageLion\AiSentinel\Api\InboundSourceInterface;
use MageLion\AiSentinel\Exception\InvalidPayloadException;
use MageLion\AiSentinel\Exception\PayloadTooLargeException;
use MageLion\AiSentinel\Exception\RateLimitExceededException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Ingestion\EventIngestor;
use MageLion\AiSentinel\Model\Processing\ImmediateProcessor;
use MageLion\AiSentinel\Model\Source\Pool;
use MageLion\AiSentinel\Model\Webhook\ClientIpResolver;
use MageLion\AiSentinel\Model\Webhook\RequestAuthenticator;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\App\CsrfAwareActionInterface;
use Magento\Framework\App\Request\Http;
use Magento\Framework\App\Request\InvalidRequestException;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\Json;
use Magento\Framework\Controller\Result\JsonFactory;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Webhook for monitoring tools: POST /aisentinel/webhook/receive/source/<source code>
 *
 * Only stores the delivery and queues it (answers in milliseconds, calls nothing external).
 * Status codes:
 *  - 202 stored and queued; 200 exact same body already received (sources retry, that is expected);
 *  - 403 module or source disabled, unknown source, bad/missing secret or sender IP not allowed.
 *    Always the same body, so a caller cannot tell which of those it was;
 *  - 400 not a JSON object; 413 too large; 429 too many events in the last minute;
 *  - 500 unexpected error (nothing stored; the source will retry).
 *
 * CSRF does not apply: the caller is a server authenticated by the shared secret, not a browser session.
 */
class Receive implements HttpPostActionInterface, CsrfAwareActionInterface
{
    private const RETRY_AFTER_SECONDS = 60;
    private const MAX_USER_AGENT_LENGTH = 255;

    /**
     * @param Http $request
     * @param JsonFactory $jsonFactory
     * @param Config $config
     * @param Pool $sourcePool
     * @param RequestAuthenticator $authenticator
     * @param EventIngestor $ingestor
     * @param ClientIpResolver $clientIpResolver
     * @param LoggerInterface $logger
     * @param ImmediateProcessor $immediateProcessor
     */
    public function __construct(
        private readonly Http $request,
        private readonly JsonFactory $jsonFactory,
        private readonly Config $config,
        private readonly Pool $sourcePool,
        private readonly RequestAuthenticator $authenticator,
        private readonly EventIngestor $ingestor,
        private readonly ClientIpResolver $clientIpResolver,
        private readonly LoggerInterface $logger,
        private readonly ImmediateProcessor $immediateProcessor
    ) {
    }

    /**
     * Authorizes the webhook delivery and stores it, or answers 403.
     *
     * @return Json
     */
    public function execute(): Json
    {
        $remoteIp = $this->clientIpResolver->resolve($this->request);
        $source = $this->resolveAuthorizedSource($remoteIp);
        if ($source === null) {
            return $this->respond(403, ['status' => 'forbidden']);
        }
        return $this->ingest($source, $remoteIp);
    }

    /**
     * Returns the requested source if the module, the source and the caller are all allowed.
     *
     * @param string|null $remoteIp
     * @return InboundSourceInterface|null Null for every "403" case, on purpose indistinguishable.
     */
    private function resolveAuthorizedSource(?string $remoteIp): ?InboundSourceInterface
    {
        if (!$this->config->isEnabled()) {
            return null;
        }
        $sourceCode = (string)$this->request->getParam('source', '');
        $source = $this->sourcePool->get($sourceCode);
        if ($source === null || !$this->config->isSourceEnabled($sourceCode)) {
            return null;
        }
        if (!$this->authenticator->isAuthorized($sourceCode, $this->request, $remoteIp)) {
            // Logged to file only: unauthenticated traffic must not be able to fill the database.
            $this->logger->warning(sprintf(
                'Webhook "%s": unauthorized request from %s',
                $sourceCode,
                $remoteIp ?? '?'
            ));
            return null;
        }
        return $source;
    }

    /**
     * Stores the delivery, queues it for processing and answers with the matching status code.
     *
     * @param InboundSourceInterface $source Already authorized.
     * @param string|null $remoteIp
     * @return Json
     */
    private function ingest(InboundSourceInterface $source, ?string $remoteIp): Json
    {
        $sourceCode = $source->getCode();
        try {
            $result = $this->ingestor->ingest(
                $source,
                (string)$this->request->getContent(),
                $remoteIp,
                $this->getUserAgent()
            );
        } catch (PayloadTooLargeException $exception) {
            return $this->respond(413, ['status' => 'payload_too_large']);
        } catch (InvalidPayloadException $exception) {
            return $this->respond(400, ['status' => 'invalid_payload']);
        } catch (RateLimitExceededException $exception) {
            $this->logger->warning(sprintf(
                'Webhook "%s": rate limit reached, delivery from %s refused',
                $sourceCode,
                $remoteIp ?? '?'
            ));
            return $this->respond(429, ['status' => 'rate_limited'])
                ->setHeader('Retry-After', (string)self::RETRY_AFTER_SECONDS, true);
        } catch (Throwable $exception) {
            $this->logger->error(sprintf(
                'Webhook "%s": could not store delivery: %s',
                $sourceCode,
                $exception->getMessage()
            ));
            return $this->respond(500, ['status' => 'error']);
        }

        if ($result['duplicate']) {
            return $this->respond(200, ['status' => 'duplicate', 'event_id' => $result['event_id']]);
        }
        $this->immediateProcessor->schedule((int)$result['event_id']);
        return $this->respond(202, ['status' => 'accepted', 'event_id' => $result['event_id']]);
    }

    /**
     * @inheritDoc
     */
    public function createCsrfValidationException(RequestInterface $request): ?InvalidRequestException
    {
        return null;
    }

    /**
     * @inheritDoc
     */
    public function validateForCsrf(RequestInterface $request): ?bool
    {
        return true;
    }

    /**
     * Builds a non-cacheable JSON response with the given status code.
     *
     * @param int $code
     * @param array $data
     * @return Json
     */
    private function respond(int $code, array $data): Json
    {
        $result = $this->jsonFactory->create();
        $result->setHttpResponseCode($code);
        $result->setHeader('Cache-Control', 'no-store', true);
        return $result->setData($data);
    }

    /**
     * Returns the caller's User-Agent header, truncated, or null when missing.
     *
     * @return string|null
     */
    private function getUserAgent(): ?string
    {
        $userAgent = $this->request->getHeader('User-Agent');
        return is_string($userAgent) && $userAgent !== ''
            ? mb_substr($userAgent, 0, self::MAX_USER_AGENT_LENGTH)
            : null;
    }
}
