<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Console\Command;

use Magento\EncryptionKey\Model\Readiness\Check;
use Magento\EncryptionKey\Model\Readiness\StoredDataInspector;
use Magento\EncryptionKey\Model\Readiness\TlsInspector;
use Magento\Framework\Console\Cli;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Read-only report of post-quantum and legacy-crypto readiness.
 */
class ReadinessCheckCommand extends Command
{
    private const OPTION_FORMAT = 'format';
    private const OPTION_SKIP_DATA = 'skip-data';
    private const OPTION_FAIL_ON_WARN = 'fail-on-warn';

    /**
     * @param TlsInspector $tlsInspector
     * @param StoredDataInspector $storedDataInspector
     */
    public function __construct(
        private readonly TlsInspector $tlsInspector,
        private readonly StoredDataInspector $storedDataInspector
    ) {
        parent::__construct();
    }

    /**
     * @inheritDoc
     */
    protected function configure()
    {
        $this->setName('encryption:readiness:check');
        $this->setDescription('Reports post-quantum and legacy-crypto readiness. Read-only.');
        $this->addOption(self::OPTION_FORMAT, null, InputOption::VALUE_REQUIRED, 'table or json', 'table');
        $this->addOption(
            self::OPTION_SKIP_DATA,
            null,
            InputOption::VALUE_NONE,
            'Skip the database scans, which read every row of the password tables.'
        );
        $this->addOption(
            self::OPTION_FAIL_ON_WARN,
            null,
            InputOption::VALUE_NONE,
            'Exit with a failure code when any check warns.'
        );

        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $format = (string)$input->getOption(self::OPTION_FORMAT);
        if (!in_array($format, ['table', 'json'], true)) {
            $output->writeln('<error>--format must be table or json.</error>');

            return Cli::RETURN_FAILURE;
        }

        $checks = [
            ...$this->tlsInspector->inspect(),
            ...$this->storedDataInspector->inspect(!$input->getOption(self::OPTION_SKIP_DATA)),
        ];
        $warnings = count(array_filter($checks, fn (Check $c) => $c->getStatus() === Check::STATUS_WARN));

        if ($format === 'json') {
            $output->writeln(
                (string)json_encode(
                    array_map(fn (Check $c) => $c->toArray(), $checks),
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
                )
            );
        } else {
            $this->renderTable($output, $checks);
            $output->writeln(sprintf('%d check(s), %d warning(s).', count($checks), $warnings));
        }

        return $warnings > 0 && $input->getOption(self::OPTION_FAIL_ON_WARN)
            ? Cli::RETURN_FAILURE
            : Cli::RETURN_SUCCESS;
    }

    /**
     * @param OutputInterface $output
     * @param Check[] $checks
     * @return void
     */
    private function renderTable(OutputInterface $output, array $checks): void
    {
        $styles = [
            Check::STATUS_PASS => '<info>PASS</info>',
            Check::STATUS_WARN => '<comment>WARN</comment>',
            Check::STATUS_INFO => 'INFO',
        ];
        $table = new Table($output);
        $table->setHeaders(['Status', 'Area', 'Detail']);
        $table->setColumnMaxWidth(2, 80);
        foreach ($checks as $check) {
            $table->addRow([$styles[$check->getStatus()] ?? $check->getStatus(), $check->getArea(), $check->getDetail()]);
        }
        $table->render();
    }
}
