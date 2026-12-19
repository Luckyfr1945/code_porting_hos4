#!/usr/bin/env python3
"""Summarize observed startup only; foreground success is not full app testing."""
from pathlib import Path
import json,re

ROOT=Path(__file__).resolve().parents[1]
CASE=ROOT/'fixes/native-zygote-logfd-20261207'
LOGS=CASE/'audit/ki-app-launch-audit'
SKIP={'com.android.camera','com.xiaomi.scanner'}

def main():
    inventory=json.loads((ROOT/'reports/app-launch-inventory-20261207.json').read_text())
    rows=[]
    for i,e in enumerate(inventory['activities'],1):
        pkg=e['package'];row={'index':i,'component':e['component'],'package':pkg,'status':'pending'}
        if pkg in SKIP:
            row['status']='excluded_camera_use';rows.append(row);continue
        names=['meta','start','exitcode','foreground','crashes','events','process-exits','memory-pressure','io-pressure']
        files={n:LOGS/(str(i)+'.'+n) for n in names}
        if not all(p.exists() for p in files.values()):rows.append(row);continue
        raw={n:p.read_text(errors='replace') for n,p in files.items()}
        row['launch_exit_code']=int(raw['exitcode'].strip())
        row['observation_started']=raw['meta'].splitlines()[1]
        row['foreground']=raw['foreground'].strip()
        for key in ['LaunchState','Activity','TotalTime','WaitTime']:
            found=re.search(r'^'+key+r':\s*(.*)$',raw['start'],re.M)
            if found:row[key]=found[1]
        crash_processes=re.findall(r'Process:\s*([^,\s]+)',raw['crashes'])
        crash_processes+=re.findall(r'Cmdline:\s*([^\s]+)',raw['crashes'])
        own_crashes=sorted({p for p in crash_processes if p==pkg or p.startswith(pkg+':')})
        row['observed_crash_processes']=own_crashes
        row['other_crash_processes']=sorted(set(crash_processes)-set(own_crashes))
        own_anr=any('am_anr' in line and pkg in line for line in raw['events'].splitlines())
        if row['launch_exit_code']==124:row['status']='launch_timeout'
        elif own_crashes:row['status']='package_crash_observed'
        elif own_anr:row['status']='package_anr_observed'
        elif row['launch_exit_code'] or 'Error:' in raw['start']:row['status']='launch_command_failed'
        elif 'Status: ok' in raw['start'] and pkg+'/' in raw['foreground']:row['status']='opened_foreground_no_observed_crash'
        elif 'Status: ok' in raw['start'] and 'com.google.android.permissioncontroller/' in raw['foreground'] and pkg+'/' in raw['events']:
            row['status']='opened_then_permission_prompt'
        elif pkg=='com.google.android.apps.bard' and 'robin.main.MainActivity' in row.get('Activity','') and 'com.google.android.googlequicksearchbox/' in raw['foreground']:
            row['status']='opened_delegate_google_assistant'
        else:row['status']='redirected_or_not_foreground_needs_review'
        row['slow_launch_over_3s']=int(row.get('TotalTime','0'))>3000
        rows.append(row)
    counts={s:sum(r['status']==s for r in rows) for s in sorted({r['status'] for r in rows})}
    report={'scope':'Launcher activity start plus three-second crash/ANR and foreground observation; no data clearing, forced stops, UI taps or full in-app flow tests',
            'counts':counts,'activities':rows,'all_scheduled_activities_observed':not any(r['status']=='pending' for r in rows)}
    (ROOT/'reports/app-launch-audit-post-v2-20261207.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(counts))
    for r in rows:
        if r['status'] not in ['pending','excluded_camera_use','opened_foreground_no_observed_crash']:
            print('REVIEW',r['index'],r['package'],r['status'])

if __name__=='__main__':main()
