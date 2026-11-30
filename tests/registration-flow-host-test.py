#!/usr/bin/env python3
"""Production Bridge lifecycle fragments with real DUM/TCP and explicit JNI-free peers."""
import pathlib
import subprocess
import tempfile

APP=pathlib.Path(__file__).resolve().parents[1]
ROOT=APP.parents[2]
LIB=pathlib.Path('/tmp/hamelinports-367-dum-host')
SOURCE=(APP/'jni/hamelinports_ims_jni.cpp').read_text()

def fragment(text,marker):
    start=text.index(marker);end=text.index('{',start)+1;depth=1
    while depth:
        depth+=(text[end]=='{')-(text[end]=='}');end+=1
    return text[start:end]

def run(source, diagnostic_header=None, test_source=None, objects=(), retry_header=None):
    callback=fragment(source,'mRegHandler.onPublicIdentity = [this]')+';'
    test=test_source if test_source is not None else (APP/'tests/host/native/registration_flow_test.cpp').read_text()
    test=test.replace('INSTALL_SUBSCRIPTION_OBSERVER',fragment(source,'mDum->setSubscriptionObserver([this]')+');').replace('INSTALL_PUBLIC_IDENTITY',callback).replace('ADD_TRANSPORTS',fragment(source,'bool addSipTransports(')).replace('TEARDOWN',fragment(source,'void tearDown()'))
    test=test.replace('INSTALL_SUBSCRIPTION_RECOVERY','\n'.join(fragment(source,marker)+';' for marker in
        ('mSubHandler.onAccepted = [this]', 'mSubHandler.onLost = [this]', 'mRegHandler.onHandle = [this]')))
    test=test.replace('SUBSCRIPTION_METHODS','\n'.join(fragment(source,marker) for marker in
        ('bool sendRegSubscriptionOnDum(', 'void maintainRegSubscriptionOnDum(')))
    loop=fragment(source,'while (mDumRun.load())')
    test=test.replace('POLL_SUBSCRIPTION_RECOVERY',
        'bridge.maintainRegSubscriptionOnDum();' if 'maintainRegSubscriptionOnDum();' in loop else '')
    with tempfile.TemporaryDirectory(prefix='ims-registration-flow-') as directory:
        work=pathlib.Path(directory)
        if diagnostic_header is not None:
            (work/'subscription_diagnostics.h').write_text(diagnostic_header)
        if retry_header is not None:
            (work/'reg_subscription_retry.h').write_text(retry_header)
        (work/'production_subscription.inc').write_text(fragment(source,'inline std::string formatHostForUri(')+'\n'+fragment(source,'class HamelinPortsSubHandler')+';')
        (work/'probe.cpp').write_text(test)
        command=['g++','-std=c++17','-DHAVE_CONFIG_H','-I'+str(LIB),'-I'+str(APP/'jni'),'-I'+str(ROOT/'external/resiprocate'),'-I'+str(work),str(work/'probe.cpp')]
        command += list(map(str, objects))
        command += [str(LIB/p) for p in ['resip/dum/libdum.a','resip/stack/libresip.a','rutil/librutil.a','rutil/dns/ares/libresipares.a']]
        command += ['-lpthread','-ldl','-o',str(work/'probe')]
        build=subprocess.run(command,capture_output=True,text=True)
        if build.returncode:raise RuntimeError(build.stderr)
        return subprocess.run([str(work/'probe')],capture_output=True,text=True,timeout=20)

def main():
    baseline=run(SOURCE)
    if baseline.returncode:raise RuntimeError(baseline.stdout+baseline.stderr)
    print(baseline.stdout.strip())
    controls={
      'fresh-registration-keeps-old-subscription-latch':('mSubscribeFired = false;\n        mSubscriptionRetry.reset();','mSubscriptionRetry.reset();'),
      'repeated-registration-duplicates-subscribe':('if (mDum && !mSubscribeFired && !mSubscriptionRetry.pending()) {','if (mDum) {'),
      'subscription-omits-protected-transport':('sub->setDestination(dst);',''),
      'new-address-contact-keeps-default-host':('mProf->setOverrideHostAndPort(resip::Uri(resip::Data(hp)));',''),
      'active-notify-unacknowledged':('LOGI("SUBSCRIBE reg: update active -> acceptUpdate");\n        h->acceptUpdate();','LOGI("SUBSCRIBE reg: update active -> acceptUpdate");'),
    }
    for name,(before,after) in controls.items():
        assert SOURCE.count(before)==1,name
        modified=SOURCE.replace(before,after,1)
        if name=='repeated-registration-duplicates-subscribe':
            modified=modified.replace('if (!mDum || mSubscribeFired) return false;', 'if (!mDum) return false;')
        mutant=run(modified)
        assert mutant.returncode!=0 and 'FAIL ' in mutant.stderr,name
        print('CAUGHT',name,mutant.stderr.strip())
    print('PASS registration flow mutations: %d/%d'%(len(controls),len(controls)))

if __name__=='__main__':main()
