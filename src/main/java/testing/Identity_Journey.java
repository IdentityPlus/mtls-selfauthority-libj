/*
 * (C) Copyright 2016 Identity+ (https://identity.plus) and others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This code is part of the identity+ API Wrapper suite and it is meant to facilitate
 * access to the identity + ReST Service. While the ReST service is not dependent
 * upon this code, this code shortens implementation time because it wraps regular
 * ReST calls into a more developer friendly package.
 *
 * You are free to make changes to this code to better suite your particular
 * implementation and keep it closed source, however, if you consider the changes are relevant to the
 * the identity + community, please consider donating your changes back to the community.
 *
 * You are permitted to use the identity.plus package names in your fork as long as the
 * code can be used exclusively to connect to the Identity + ReST API services.
 *
 * Please submit bugs or improvement requests at https://identity.plus/
 *
 * Contributors:
 *     Stefan Harsan Farr
 */
package testing;

import java.io.File;
import java.math.BigInteger;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.function.Supplier;

import identity.plus.Perimeter;
import identity.plus.Selfauthority;
import identity.plus.selfauthority.payloads.Backup_Identity_Profile;
import identity.plus.selfauthority.payloads.Identity_Profile;
import identity.plus.selfauthority.payloads.Intent_Type;
import identity.plus.selfauthority.util.Filesystem_ID_Wallet;
import identity.plus.selfauthority.util.Filesystem_Service_ID_Wallet;
import identity.plus.selfauthority.util.Identity_Plus_Utils;
import identity.plus.selfauthority.util.Mem_Perimeter_KV_Store;

/**
 * A manual end-to-end check of the library against a live broker: provisioning, service and agent
 * rotation, agent management, profile validation and caching, binding, serialization and intents.
 * Each step prints its result and duration; a failing step prints the error and the run continues.
 *
 * System properties (see TESTING.md for how to prepare identity + and obtain them):
 * <ul>
 * <li>{@code id_directory}: where the agent ID, service ID and trust chain are kept (required);</li>
 * <li>{@code target_sn}: the serial number (hex, colons allowed) of a client certificate to validate (required);</li>
 * <li>{@code enrollment_token}: an autoprovisioning token, used only if the agent wallet is empty;</li>
 * <li>{@code target_srv}: a service the agent's service administers, to create an autoprovisioning token for;</li>
 * <li>{@code broker}: the identity + broker; {@code identity.plus} by default.</li>
 * </ul>
 */
public class Identity_Journey {   
    /** Not used: the journey runs from {@link #main(String[])}. */
    public Identity_Journey() {
    }

    /**
     * Runs the journey.
     *
     * @param args  unused; see the system properties in the class description
     * @throws Exception if a step outside the numbered tests fails, for example provisioning
     */
    public static void main(String[] args) throws Exception{
        var broker = System.getProperty("broker") != null ? System.getProperty("broker") : "identity.plus";
        BigInteger target_sn = new BigInteger(System.getProperty("target_sn").replace(":", ""), 16);
        String target_service = System.getProperty("target_srv");
        String enrollment_token = System.getProperty("enrollment_token");
        String id_dir = System.getProperty("id_directory");

        var agent = Selfauthority.provision(
                                new Filesystem_ID_Wallet(Path.of(id_dir), "lib_j agent"),
                                broker,
                                new File(id_dir + "/service-id/identity-plus-root-ca.cer").exists() ? List.of(Path.of(id_dir + "/service-id/identity-plus-root-ca.cer")) : List.of(),
                                () -> {return enrollment_token;}
                        );

        var perimeter = new Perimeter(
                            agent, 
                            new Filesystem_Service_ID_Wallet(Path.of(id_dir + "/service-id")),
                            new Mem_Perimeter_KV_Store(Duration.of(5, ChronoUnit.MINUTES), Duration.of(2, ChronoUnit.HOURS), Duration.of(2, ChronoUnit.DAYS))
                        );
        
        run_test("Getting agents:", () -> agent.agents());
        run_test("Getting trust chain:", () -> perimeter.get_trust_chain());
        run_test("Updating service id:", () -> perimeter.update_service_identity() + "");
        run_test("Renewing service id:", () -> perimeter.renew_service_identity() + "");
        run_test("Updating agent id:", () -> agent.update() + "");
        run_test("Renewing agent id:", () -> agent.renew() + "");
        run_test("Assisting a service enrollment:", () -> agent.assist_enroll(target_service));
        run_test("Checking connection type:", () -> agent.mtls_http_call("GET", "https://selfauthority." + broker + "/api/rest/v2/session/connection-type", "").body());
        run_test("Validating a person's certificate:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Validating an invalid certificate:", () -> perimeter.identity_profile(new BigInteger("129411812341234123412341234123412341234")) + "");
        run_test("Testing caching by validating the same cert again:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Binding a fake local account to person:", () -> perimeter.bind("xyz-fake-self-account-for-testing", target_sn) + "");
        run_test("Pulling profile again to test cache invalidation:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Validating profile serialization by comparing one to its deserialized version:", () -> {
                    Identity_Profile p = perimeter.identity_profile(target_sn);
                    boolean equal = true;
                    Backup_Identity_Profile bip = new Backup_Identity_Profile(p, 99L, 199L);
                    for(int i = 0; i < 10000; i++) {
                        Backup_Identity_Profile bip_echo = Backup_Identity_Profile.from_json(Identity_Plus_Utils.json(bip.to_json()));
                        equal &= bip.equals(bip_echo);
                        bip = bip_echo;
                    }

                    return equal ? "checked" : "failed";
            });
        run_test("Re-testing caching by validating the same cert again:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Unbinding the fake local account to person:", () -> perimeter.unbind("xyz-fake-self-account-for-testing") + "");
        run_test("Pulling profile again to test cache invalidation:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Creating an intent:", () -> perimeter.create_intent("abc", Intent_Type.discover, false) + "");
        
        System.out.println("\nEnabling autorotation and rotation listener... Press enter to exit test suite");
        agent.on_rotation((event, mtls_id) ->{
            System.out.println("... rotating " + event);
            System.out.println("... new mtls id:  " + mtls_id);            
            System.out.println("Press enter to exit test suite");            
        });
        
        agent.enable_autorotation(Duration.of(1, ChronoUnit.MINUTES));
        
       System.in.read();
        agent.close();
    }
    
    private static int iterator = 0;
    /** Runs one step, printing its number, result (or error) and duration. */
    private static final void run_test(String subject, Supplier<String> sup){
        long tzero = System.currentTimeMillis();
        System.out.println("\n" + ((iterator < 10) ? "0" : "") + (iterator++) + ". " + subject);
        try{
            System.out.println(sup.get());
        }
        catch(Exception e) {
            System.err.println("failed: " + e);
        }
        
        System.out.println("----------------\ndt = " + (System.currentTimeMillis() - tzero) + "ms");
    }
}