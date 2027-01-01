<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Setup\Patch\Data;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Moves the global "Allowlisted Addresses Skip Path Rules" setting (1.1.0) to each path rule: when it was off,
 * the existing rules keep applying to everyone. The setting is then removed from the database.
 */
class MigratePathRulesAllowlistSetting implements DataPatchInterface
{
    private const PATH = 'magelion_aisentinel/path_rules/exempt_allowlist';

    /**
     * @param ModuleDataSetupInterface $moduleDataSetup
     * @param ScopeConfigInterface $scopeConfig
     */
    public function __construct(
        private readonly ModuleDataSetupInterface $moduleDataSetup,
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    /**
     * @inheritDoc
     */
    public function apply(): self
    {
        $connection = $this->moduleDataSetup->getConnection();
        $configTable = $this->moduleDataSetup->getTable('core_config_data');
        $value = $connection->fetchOne(
            $connection->select()->from($configTable, ['value'])->where('path = ?', self::PATH)
                ->where('scope = ?', ScopeConfigInterface::SCOPE_TYPE_DEFAULT)
        );
        if ($value === false) {
            // Not in the database: it may be locked in app/etc/config.php or env.php (1.1.0 default: on).
            $value = $this->scopeConfig->getValue(self::PATH) ?? '1';
        }
        if ((string)$value === '0') {
            $connection->update(
                $this->moduleDataSetup->getTable('magelion_aisentinel_path_rule'),
                ['allowlist_exempt' => 0]
            );
        }
        $connection->delete($configTable, ['path = ?' => self::PATH]);
        return $this;
    }

    /**
     * @inheritDoc
     */
    public static function getDependencies(): array
    {
        return [];
    }

    /**
     * @inheritDoc
     */
    public function getAliases(): array
    {
        return [];
    }
}
