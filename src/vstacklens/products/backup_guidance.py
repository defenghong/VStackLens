"""Describe captured backup configuration without assigning a new historical grade."""
from datetime import datetime, timezone


def backup_guidance(values, product):
    enabled = values.get('backup_enabled', values.get('automatic_backup_enabled'))
    verified = 'backup_enabled' in values or values.get('backup_configuration_verified') is True
    unconfigured = verified and (enabled is False or values.get('configuration') == [])
    label = 'NSX Manager' if product == 'nsx' else 'AVI Controller'
    success = values.get('latest_success') or values.get('last_success')
    moment = success.get('end_time') or success.get('timestamp') if isinstance(success, dict) else success
    try:
        if isinstance(moment, (int, float)) and not isinstance(moment, bool):
            moment = datetime.fromtimestamp(moment / 1000 if moment > 100_000_000_000 else moment, timezone.utc)
        else:
            moment = datetime.fromisoformat(str(moment).replace('Z', '+00:00'))
        history = '最近一次已记录成功：' + moment.strftime('%Y-%m-%d %H:%M')
    except (ValueError, TypeError, OSError, OverflowError):
        complete = values.get('backup_history_complete') is True or values.get('history_data_incomplete') is False
        history = '没有成功记录' if complete else '未取得成功记录'
    evaluations = values.get('backup_schedule_evaluation')
    if isinstance(evaluations, list):
        descriptions = [item.get('description') for item in evaluations if isinstance(item, dict) and item.get('description')]
        if descriptions:
            history = ' '.join(dict.fromkeys(descriptions))
    if not unconfigured:
        return {'unconfigured': False, 'history': history, 'impact': '',
                'recommendation': f'核对{label}备份计划及最近任务，确认一次成功备份后重新巡检。',
                'steps': ['核对最近备份任务及失败原因。', '手动执行一次备份，确认结果为成功后重新巡检。']}
    location = 'NSX Manager“系统 > 备份和还原”' if product == 'nsx' else 'AVI Controller 备份配置页面'
    target = 'SFTP 备份服务器' if product == 'nsx' else '产品支持的远程备份目标'
    return {'unconfigured': True, 'history': history,
            'impact': f'{label}故障或配置被误改后，无法从备份恢复配置。',
            'recommendation': f'配置{target}并启用自动备份计划，完成后手动执行一次备份，确认成功。',
            'steps': [f'在{location}配置{target}。', '设置并启用自动备份计划。',
                      '手动执行一次备份，确认结果为成功。', '重新巡检；配置备份不影响业务。']}
