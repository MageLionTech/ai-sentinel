<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Elasticsearch;

use Magento\Framework\Data\OptionSourceInterface;

/**
 * How the Elasticsearch / OpenSearch verification authenticates.
 */
class AuthType implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => ElasticsearchConfig::AUTH_NONE, 'label' => __('None')],
            ['value' => ElasticsearchConfig::AUTH_API_KEY, 'label' => __('API key')],
            ['value' => ElasticsearchConfig::AUTH_BASIC, 'label' => __('Basic (user and password)')],
        ];
    }
}
